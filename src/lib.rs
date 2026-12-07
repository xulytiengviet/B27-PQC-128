#![forbid(unsafe_code)]
//! Research protocol, not a validated cryptographic module or Bitcoin wallet.
use ml_dsa::{MlDsa65, SigningKey as MlSecret, VerifyingKey as MlPublic};
use slh_dsa::{Sha2_128s, SigningKey as SlhSecret, VerifyingKey as SlhPublic};
use sha2::{Digest, Sha256};

const MAGIC: &[u8; 8] = b"B27PQC\x01\x01";
const DOMAIN: &[u8] = b"B27-PQC-128/v1/hybrid-and\0";
pub const MAX_PAYLOAD: usize = 1024 * 1024;
pub const ML_SIGNATURE: usize = 3309;
pub const SLH_SIGNATURE: usize = 7856;
pub const PUBLIC_KEY_LEN: usize = 1952 + 32;
const HEADER: usize = 20;
const FRAME_OVERHEAD: usize = 41;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error { Limit, Format, Context, Signature, Codec, Crypto }

/// Caller must keep this in trusted memory; no secret export or Debug.
pub struct SigningKeys {
    ml: MlSecret<MlDsa65>,
    slh: SlhSecret<Sha2_128s>,
}
pub struct PublicKeys {
    ml: MlPublic<MlDsa65>,
    slh: SlhPublic<Sha2_128s>,
}

impl SigningKeys {
    pub fn generate() -> Self {
        use ml_dsa::Generate;
        Self {
            ml: MlSecret::generate(),
            slh: SlhSecret::new(&mut rand_core::OsRng),
        }
    }
    pub fn public_keys(&self) -> PublicKeys {
        use ml_dsa::Keypair as _;
        use slh_dsa::signature::Keypair as _;
        PublicKeys {
            ml: self.ml.verifying_key().to_owned(),
            slh: self.slh.verifying_key().to_owned(),
        }
    }
    /// Sign an exact byte sequence; context is application/network/purpose.
    /// Sequence freshness is the responsibility of the calling application.
    pub fn seal(&self, context: &[u8], sequence: u64, payload: &[u8])
        -> Result<Vec<u8>, Error>
    {
        check_context(context)?;
        if payload.len() > MAX_PAYLOAD { return Err(Error::Limit); }
        // Mode 0 only: deterministic, lossless, no decompression amplification.
        let frame = b27_primitives::compress(payload, 0).map_err(|_| Error::Codec)?;
        let mut wire = Vec::with_capacity(HEADER + frame.len() + ML_SIGNATURE + SLH_SIGNATURE);
        wire.extend_from_slice(MAGIC);
        wire.extend_from_slice(&sequence.to_be_bytes());
        wire.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        wire.extend_from_slice(&frame);
        let message = transcript(context, &self.public_keys(), &wire);
        let ml: ml_dsa::Signature<MlDsa65> =
            ml_dsa::Signer::try_sign(&self.ml, &message).map_err(|_| Error::Crypto)?;
        let slh: slh_dsa::Signature<Sha2_128s> =
            slh_dsa::signature::Signer::try_sign(&self.slh, &message).map_err(|_| Error::Crypto)?;
        wire.extend_from_slice(&ml.encode());
        wire.extend_from_slice(&slh.to_bytes());
        Ok(wire)
    }
}

impl PublicKeys {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.ml.encode());
        out.extend_from_slice(&self.slh.to_bytes());
        out
    }
    /// Import ONLY from an authenticated trust store or verified provisioning.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != PUBLIC_KEY_LEN { return Err(Error::Format); }
        let ml_bytes = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&bytes[..1952])
            .map_err(|_| Error::Format)?;
        let ml = MlPublic::decode(&ml_bytes);
        let slh = SlhPublic::try_from(&bytes[1952..]).map_err(|_| Error::Format)?;
        Ok(Self { ml, slh })
    }
    /// Verify BOTH signatures before decoding. Unknown suite/version is rejected.
    pub fn open(&self, context: &[u8], expected_sequence: u64, wire: &[u8])
        -> Result<Vec<u8>, Error>
    {
        check_context(context)?;
        if wire.len() < HEADER + FRAME_OVERHEAD + ML_SIGNATURE + SLH_SIGNATURE
            || wire.len() > HEADER + FRAME_OVERHEAD + MAX_PAYLOAD + ML_SIGNATURE + SLH_SIGNATURE
            || &wire[..8] != MAGIC { return Err(Error::Format); }
        let seq = u64::from_be_bytes(wire[8..16].try_into().map_err(|_| Error::Format)?);
        if seq != expected_sequence { return Err(Error::Context); }
        let n = u32::from_be_bytes(wire[16..20].try_into().map_err(|_| Error::Format)?) as usize;
        if !(FRAME_OVERHEAD..=MAX_PAYLOAD + FRAME_OVERHEAD).contains(&n)
            || wire.len() != HEADER + n + ML_SIGNATURE + SLH_SIGNATURE
        { return Err(Error::Format); }
        let end = HEADER + n;
        let frame = &wire[HEADER..end];
        // Reject all compressed/legacy formats before invoking upstream.
        if &frame[..4] != b"B27N" || frame[4] != 0 { return Err(Error::Format); }
        let original = u32::from_be_bytes(frame[5..9].try_into().map_err(|_| Error::Format)?) as usize;
        if original != n - FRAME_OVERHEAD { return Err(Error::Format); }
        let ml = ml_dsa::Signature::<MlDsa65>::try_from(&wire[end..end + ML_SIGNATURE])
            .map_err(|_| Error::Signature)?;
        let slh = slh_dsa::Signature::<Sha2_128s>::try_from(&wire[end + ML_SIGNATURE..])
            .map_err(|_| Error::Signature)?;
        let message = transcript(context, self, &wire[..end]);
        ml_dsa::Verifier::verify(&self.ml, &message, &ml).map_err(|_| Error::Signature)?;
        slh_dsa::signature::Verifier::verify(&self.slh, &message, &slh).map_err(|_| Error::Signature)?;
        b27_primitives::decompress(frame).map_err(|_| Error::Codec)
    }
    /// Display-only fingerprint; not a substitute for trusted full public keys.
    /// Five B27 digits per 16-bit word, zero padded, alphabet a..z and space.
    pub fn base27_fingerprint(&self) -> String {
        let hash = Sha256::digest(self.encode());
        let mut out = String::with_capacity(80);
        for chunk in hash.chunks_exact(2) {
            let value = u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            for i in 0..5 {
                let d = b27_primitives::b27_digit(value, i);
                out.push(if d == 26 { ' ' } else { (b'a' + d as u8) as char });
            }
        }
        out
    }
}

/// Map a B27 digit to three balanced trits, most significant first.
/// Encoding only; it introduces no cryptographic entropy.
pub fn balanced_trits(digit: u8) -> Option<[i8; 3]> {
    if digit >= 27 { return None; }
    Some([(digit / 9) as i8 - 1, ((digit / 3) % 3) as i8 - 1, (digit % 3) as i8 - 1])
}

fn check_context(context: &[u8]) -> Result<(), Error> {
    if context.is_empty() || context.len() > 255 { Err(Error::Context) } else { Ok(()) }
}
fn transcript(context: &[u8], keys: &PublicKeys, unsigned_wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + 1 + context.len() + PUBLIC_KEY_LEN + unsigned_wire.len());
    out.extend_from_slice(DOMAIN);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out.extend_from_slice(&keys.encode());
    out.extend_from_slice(unsigned_wire);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trits_bijective() {
        for d in 0..27 {
            let t = balanced_trits(d).unwrap();
            assert_eq!(9 * (t[0] + 1) as i32 + 3 * (t[1] + 1) as i32 + (t[2] + 1) as i32, d as i32);
        }
        assert_eq!(balanced_trits(27), None);
    }
    #[test]
    fn signed_roundtrip_and_rejections() {
        let sk = SigningKeys::generate();
        let pk = PublicKeys::decode(&sk.public_keys().encode()).unwrap();
        let context = b"b27/test/v1";
        let data = "Tiếng Việt — CVNSS4.0".as_bytes();
        let wire = sk.seal(context, 42, data).unwrap();
        assert_eq!(pk.open(context, 42, &wire).unwrap(), data);
        assert_eq!(pk.base27_fingerprint().len(), 80);
        assert!(pk.open(b"other", 42, &wire).is_err());
        assert!(pk.open(context, 43, &wire).is_err());
        assert!(SigningKeys::generate().public_keys().open(context, 42, &wire).is_err());
        for pos in [0, 6, 7, 19, 24, HEADER + FRAME_OVERHEAD,
                    wire.len() - SLH_SIGNATURE - 1, wire.len() - 1] {
            let mut changed = wire.clone();
            changed[pos] ^= 1;
            assert!(pk.open(context, 42, &changed).is_err(), "offset {pos}");
        }
        for len in [0, 7, 20, wire.len()-1] {
            assert!(pk.open(context, 42, &wire[..len]).is_err());
        }
        let mut extra = wire.clone();
        extra.push(0);
        assert!(pk.open(context, 42, &extra).is_err());
        assert!(sk.seal(b"", 42, data).is_err());
        assert!(sk.seal(context, 42, &vec![0; MAX_PAYLOAD+1]).is_err());
        assert!(PublicKeys::decode(&[]).is_err());
    }
}
