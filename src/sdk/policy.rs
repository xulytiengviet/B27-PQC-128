use super::{digest,SdkError};
use crate::{PublicKeys,SigningKeys,MAX_PAYLOAD,PUBLIC_KEY_LEN};
use serde::{Deserialize,Serialize};
use std::collections::BTreeSet;
const POLICY_CONTEXT:&[u8]=b"B27-SDK/policy/v1";
const POLICY_MAX:usize=512*1024;

#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Intent{Document,Firmware}
impl Intent{pub(crate) fn code(self)->u8{match self{Self::Document=>1,Self::Firmware=>2}}}

#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity{
    pub identity:String,
    pub key_id:String,
    pub public_key_hex:String,
    pub intents:Vec<Intent>,
}
#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy{
    pub schema:u32,
    pub deployment:String,
    pub revision:u64,
    pub max_payload:u32,
    pub identities:Vec<Identity>,
}
pub(crate) fn valid_name(s:&str)->bool{
    !s.is_empty() && s.len()<=64 && s.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))
}
impl Policy{
    fn validate(&self,authority:&[u8])->Result<(),SdkError>{
        if self.schema!=1 || !valid_name(&self.deployment) || self.revision==0 ||
           self.revision>i64::MAX as u64 || self.max_payload==0 ||
           self.max_payload as usize>MAX_PAYLOAD || self.identities.is_empty() || self.identities.len()>64 {
            return Err(SdkError::InvalidPolicy);
        }
        let mut names=BTreeSet::new();let mut ids=BTreeSet::new();let mut keys=BTreeSet::new();
        for i in &self.identities{
            if !valid_name(&i.identity)||!valid_name(&i.key_id)||!names.insert(&i.identity)||
               !ids.insert(&i.key_id)||i.intents.is_empty()||i.intents.len()>2||
               i.intents.iter().collect::<BTreeSet<_>>().len()!=i.intents.len()||
               i.public_key_hex.len()!=2*PUBLIC_KEY_LEN{return Err(SdkError::InvalidPolicy);}
            let pk=hex::decode(&i.public_key_hex).map_err(|_|SdkError::InvalidPolicy)?;
            if hex::encode(&pk)!=i.public_key_hex ||
               PublicKeys::decode(&pk).is_err() || !keys.insert(pk.clone()) ||
               pk[..1952]==authority[..1952] || pk[1952..]==authority[1952..] {
                return Err(SdkError::InvalidPolicy);
            }
        }
        Ok(())
    }
}

/// Offline test policy authority; keep it separate from application signing keys.
/// Never accept the authority from the envelope itself.
pub struct PolicyAuthority{keys:SigningKeys}
impl PolicyAuthority{
    pub fn generate()->Self{Self{keys:SigningKeys::generate()}}
    pub fn public_key(&self)->Vec<u8>{self.keys.public_keys().encode()}
    pub fn issue(&self,p:&Policy)->Result<SignedPolicy,SdkError>{
        p.validate(&self.public_key())?;
        let bytes=serde_json::to_vec(p).map_err(|_|SdkError::InvalidPolicy)?;
        if bytes.len()>POLICY_MAX{return Err(SdkError::Limit);}
        let wire=self.keys.seal(POLICY_CONTEXT,p.revision,&bytes).map_err(|_|SdkError::InvalidPolicy)?;
        Ok(SignedPolicy{revision:p.revision,envelope:wire})
    }
}
#[derive(Debug,Clone)]
pub struct SignedPolicy{pub revision:u64,pub envelope:Vec<u8>}
impl SignedPolicy{
    pub fn verify(&self,authority:&[u8],deployment:&str,min_revision:u64)->Result<(Policy,[u8;32]),SdkError>{
        if !valid_name(deployment)||min_revision==0||self.revision<min_revision||
           self.envelope.len()>POLICY_MAX+11226{return Err(SdkError::InvalidPolicy);}
        let pk=PublicKeys::decode(authority).map_err(|_|SdkError::Untrusted)?;
        let bytes=pk.open(POLICY_CONTEXT,self.revision,&self.envelope).map_err(|_|SdkError::Untrusted)?;
        let policy:Policy=serde_json::from_slice(&bytes).map_err(|_|SdkError::InvalidPolicy)?;
        if policy.revision!=self.revision||policy.deployment!=deployment||
           serde_json::to_vec(&policy).map_err(|_|SdkError::InvalidPolicy)?!=bytes {
            return Err(SdkError::InvalidPolicy);
        }
        policy.validate(authority)?;
        Ok((policy,digest(&bytes)))
    }
}
