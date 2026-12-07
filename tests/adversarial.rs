use b27_pqc_128::{balanced_trits, PublicKeys, SigningKeys, MAX_PAYLOAD, ML_SIGNATURE, SLH_SIGNATURE};
use std::sync::OnceLock;
fn keys() -> &'static SigningKeys {
    static KEYS: OnceLock<SigningKeys> = OnceLock::new();
    KEYS.get_or_init(SigningKeys::generate)
}
#[test]
fn upstream_codec_interop() {
    for payload in [b"".as_slice(), b"abc", "Tiếng Việt".as_bytes(), &[0,255,0,1]] {
        let frame = b27_primitives::compress(payload, 0).unwrap();
        assert_eq!(&frame[..5], b"B27N\0");
        assert_eq!(b27_primitives::decompress(&frame).unwrap(), payload);
        let signed = keys().seal(b"interop", 7, payload).unwrap();
        assert_eq!(&signed[20..20+frame.len()], frame);
        assert_eq!(keys().public_keys().open(b"interop", 7, &signed).unwrap(), payload);
    }
}
#[test]
fn base27_exhaustive() {
    for a in 0..27 { for b in 0..27 { for c in 0..27 {
        let x = b27_primitives::b27_pack5(0,0,a,b,c);
        for (i, d) in [0,0,a,b,c].into_iter().enumerate() {
            assert_eq!(b27_primitives::b27_digit(x,i as u32),d);
        }
    }}}
    for d in 27..=255 { assert!(balanced_trits(d).is_none()); }
}
#[test]
fn signature_stripping_splicing_and_corruption() {
    let k = keys();
    let p = k.public_keys();
    let a = k.seal(b"test", 1, b"one").unwrap();
    let b = k.seal(b"test", 1, b"two").unwrap();
    let n = a.len()-ML_SIGNATURE-SLH_SIGNATURE;
    for (start,end) in [(n,n+ML_SIGNATURE),(n+ML_SIGNATURE,a.len())] {
        let mut x = a.clone();
        x[start..end].copy_from_slice(&b[start..end]);
        assert!(p.open(b"test",1,&x).is_err());
        let mut x = a.clone();
        x.drain(start..end);
        assert!(p.open(b"test",1,&x).is_err());
    }
    let other = SigningKeys::generate().public_keys().encode();
    let own = p.encode();
    let mut mix = own.clone();
    mix[1952..].copy_from_slice(&other[1952..]);
    assert!(PublicKeys::decode(&mix).unwrap().open(b"test",1,&a).is_err());
    mix = own;
    mix[..1952].copy_from_slice(&other[..1952]);
    assert!(PublicKeys::decode(&mix).unwrap().open(b"test",1,&a).is_err());
}
#[test]
fn lengths_versions_context_and_sequence() {
    let k=keys(); let p=k.public_keys();
    let w=k.seal(b"x",u64::MAX,b"payload").unwrap();
    for i in 0..w.len() { assert!(p.open(b"x",u64::MAX,&w[..i]).is_err()); }
    for byte in 0..=255u8 {
        for pos in [6,7,24] {
            if byte==w[pos] {continue;}
            let mut x=w.clone(); x[pos]=byte;
            assert!(p.open(b"x",u64::MAX,&x).is_err());
        }
    }
    for length in [0u32,40,u32::MAX,MAX_PAYLOAD as u32+42] {
        let mut x=w.clone(); x[16..20].copy_from_slice(&length.to_be_bytes());
        assert!(p.open(b"x",u64::MAX,&x).is_err());
    }
    assert!(p.open(b"x",0,&w).is_err());
    assert!(p.open(&[0;256],u64::MAX,&w).is_err());
    assert!(k.seal(&[0;256],0,b"").is_err());
    let data=vec![0xa5;MAX_PAYLOAD];
    let w=k.seal(&[42;255],0,&data).unwrap();
    assert_eq!(p.open(&[42;255],0,&w).unwrap(),data);
}
#[test]
fn malformed_input_no_panic() {
    let p=keys().public_keys();
    let mut x=0x12345678u32;
    for len in 0..2048 {
        let data:Vec<u8>=(0..len).map(|_|{x=x.wrapping_mul(1664525).wrapping_add(1013904223);(x>>24) as u8}).collect();
        assert!(p.open(b"fuzz",0,&data).is_err());
    }
    // Exercise long malformed input paths rather than just the minimum length.
    let w=keys().seal(b"fuzz",0,b"abc").unwrap();
    for i in 0..20 {
        let mut bad=w.clone(); bad[i]^=0xff;
        assert!(p.open(b"fuzz",0,&bad).is_err());
    }
}
