//! Intent-based experimental SDK. The raw v1 core remains available for research.
//! No confidentiality, production key store, TLS, or automatic fallback.
mod policy;
mod state;
pub use policy::{Intent, Identity, Policy, SignedPolicy, PolicyAuthority};
pub use state::State;
use crate::{PublicKeys, SigningKeys};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdkError {
    InvalidPolicy, Untrusted, Denied, StalePolicy, Replay, State, Backend,
    InvalidEnvelope, Limit, SequenceExhausted,
}
impl std::fmt::Display for SdkError {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { write!(f,"B27 SDK: {self:?}") }
}
impl std::error::Error for SdkError {}

/// Trusted local adapter. A malicious backend can disclose secrets or refuse service.
/// The SDK independently verifies returned envelopes against the signed policy.
pub trait KeyBackend {
    fn public_key(&self, key_id:&str)->Result<Vec<u8>,SdkError>;
    fn sign(&self,key_id:&str,context:&[u8],sequence:u64,data:&[u8])->Result<Vec<u8>,SdkError>;
}

/// Volatile test backend. No export, persistence, HSM isolation or zeroization guarantee.
#[derive(Default)]
pub struct MemoryBackend { keys:BTreeMap<String,SigningKeys> }
impl MemoryBackend {
    pub fn generate_key(&mut self,key_id:&str)->Result<Vec<u8>,SdkError>{
        if !policy::valid_name(key_id) || self.keys.contains_key(key_id) {return Err(SdkError::Denied);}
        if self.keys.len()>=64 {return Err(SdkError::Limit);}
        let keys=SigningKeys::generate();
        let pk=keys.public_keys().encode();
        self.keys.insert(key_id.to_owned(),keys);
        Ok(pk)
    }
    /// Drops a local handle; does not claim secure memory erasure or global revocation.
    pub fn remove_key(&mut self,key_id:&str)->Result<(),SdkError>{
        self.keys.remove(key_id).map(|_|()).ok_or(SdkError::Backend)
    }
}
impl KeyBackend for MemoryBackend {
    fn public_key(&self,id:&str)->Result<Vec<u8>,SdkError>{
        Ok(self.keys.get(id).ok_or(SdkError::Backend)?.public_keys().encode())
    }
    fn sign(&self,id:&str,ctx:&[u8],seq:u64,data:&[u8])->Result<Vec<u8>,SdkError>{
        self.keys.get(id).ok_or(SdkError::Backend)?.seal(ctx,seq,data).map_err(|_|SdkError::Backend)
    }
}

pub struct Sdk<B:KeyBackend> { policy:Policy, digest:[u8;32], state:State, backend:B }
impl<B:KeyBackend> Sdk<B>{
    /// Authority, deployment and minimum revision are provisioned OUT OF BAND.
    /// State is local, trusted, and must not be restored from a stale backup.
    pub fn start(backend:B,mut state:State,signed:&SignedPolicy,authority:&[u8],
                 deployment:&str,min_revision:u64)->Result<Self,SdkError>{
        let (policy,digest)=signed.verify(authority,deployment,min_revision)?;
        state.activate(deployment,policy.revision,&digest)?;
        Ok(Self{policy,digest,state,backend})
    }
    fn authorization(&self,identity:&str,intent:Intent)->Result<(String,PublicKeys,Vec<u8>),SdkError>{
        let entry=self.policy.identities.iter().find(|i|i.identity==identity).ok_or(SdkError::Denied)?;
        if !entry.intents.contains(&intent){return Err(SdkError::Denied);}
        let key=PublicKeys::decode(&hex::decode(&entry.public_key_hex).map_err(|_|SdkError::InvalidPolicy)?)
            .map_err(|_|SdkError::InvalidPolicy)?;
        let mut context=b"B27-SDK/v1/intent\0".to_vec();
        context.extend_from_slice(&self.digest);
        context.push(intent.code());
        context.push(identity.len() as u8);
        context.extend_from_slice(identity.as_bytes());
        Ok((entry.key_id.clone(),key,context))
    }
    fn sign_intent(&mut self,identity:&str,intent:Intent,data:&[u8])->Result<Vec<u8>,SdkError>{
        if data.len()>self.policy.max_payload as usize{return Err(SdkError::Limit);}
        let (id,pk,ctx)=self.authorization(identity,intent)?;
        if self.backend.public_key(&id)?!=pk.encode(){return Err(SdkError::Untrusted);}
        // Reserve before signing. A failed signing operation burns a sequence.
        let seq=self.state.reserve(&self.digest,identity,intent.code())?;
        let wire=self.backend.sign(&id,&ctx,seq,data)?;
        let recovered=pk.open(&ctx,seq,&wire).map_err(|_|SdkError::InvalidEnvelope)?;
        if recovered!=data{return Err(SdkError::InvalidEnvelope);}
        self.state.check_active(&self.digest)?;
        Ok(wire)
    }
    fn verify_intent(&mut self,identity:&str,intent:Intent,wire:&[u8])->Result<Vec<u8>,SdkError>{
        let (_,pk,ctx)=self.authorization(identity,intent)?;
        // The header is untrusted until verified by the core.
        let max=self.policy.max_payload as usize+11226;
        if wire.len()<11226 || wire.len()>max{return Err(SdkError::Limit);}
        let seq=u64::from_be_bytes(wire[8..16].try_into().map_err(|_|SdkError::InvalidEnvelope)?);
        let data=pk.open(&ctx,seq,wire).map_err(|_|SdkError::InvalidEnvelope)?;
        if data.len()>self.policy.max_payload as usize{return Err(SdkError::Limit);}
        // Commit before returning payload: at-most-once admission, NOT atomic application effects.
        self.state.consume(&self.digest,identity,intent.code(),seq)?;
        Ok(data)
    }
    pub fn sign_document(&mut self,identity:&str,data:&[u8])->Result<Vec<u8>,SdkError>{
        self.sign_intent(identity,Intent::Document,data)
    }
    pub fn verify_document(&mut self,identity:&str,wire:&[u8])->Result<Vec<u8>,SdkError>{
        self.verify_intent(identity,Intent::Document,wire)
    }
    pub fn sign_firmware(&mut self,identity:&str,data:&[u8])->Result<Vec<u8>,SdkError>{
        self.sign_intent(identity,Intent::Firmware,data)
    }
    pub fn verify_firmware(&mut self,identity:&str,wire:&[u8])->Result<Vec<u8>,SdkError>{
        self.verify_intent(identity,Intent::Firmware,wire)
    }
    pub fn policy_revision(&self)->u64{self.policy.revision}
    pub fn policy_digest(&self)->[u8;32]{self.digest}
}
pub(crate) fn digest(data:&[u8])->[u8;32]{Sha256::digest(data).into()}
