#![cfg(feature="sdk")]
use b27_pqc_128::sdk::*;
use std::path::PathBuf;
struct Temp(PathBuf);
impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("b27-sdk-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));std::fs::create_dir(&p).unwrap();Self(p)}}
impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn policy(pk:Vec<u8>)->Policy{Policy{schema:1,deployment:"lab".into(),revision:1,max_payload:64,
    identities:vec![Identity{identity:"alice".into(),key_id:"alice-v1".into(),public_key_hex:hex::encode(pk),intents:vec![Intent::Document,Intent::Firmware]}]}}
#[test]
fn intent_replay_restart_rotation_and_rollback(){
    let t=Temp::new();let path=t.0.join("state.db");
    let a=PolicyAuthority::generate();let auth=a.public_key();
    let mut backend=MemoryBackend::default();
    let mut p=policy(backend.generate_key("alice-v1").unwrap());
    let s=a.issue(&p).unwrap();
    assert!(State::open(&path).is_err());
    let mut sdk=Sdk::start(backend,State::initialize(&path).unwrap(),&s,&auth,"lab",1).unwrap();
    assert!(State::initialize(&path).is_err());
    let wire=sdk.sign_document("alice",b"document").unwrap();
    assert!(sdk.verify_firmware("alice",&wire).is_err());
    assert!(sdk.sign_document("unknown",b"x").is_err());
    assert_eq!(sdk.verify_document("alice",&wire).unwrap(),b"document");
    assert_eq!(sdk.verify_document("alice",&wire),Err(SdkError::Replay));
    let next=sdk.sign_document("alice",b"next").unwrap();
    let mut verifier=Sdk::start(MemoryBackend::default(),State::open(&path).unwrap(),&s,&auth,"lab",1).unwrap();
    assert_eq!(verifier.verify_document("alice",&wire),Err(SdkError::Replay));
    assert_eq!(verifier.verify_document("alice",&next).unwrap(),b"next");
    let mut rotated=MemoryBackend::default();
    p.identities[0].key_id="alice-v2".into();p.identities[0].public_key_hex=hex::encode(rotated.generate_key("alice-v2").unwrap());
    p.revision=2;
    let s2=a.issue(&p).unwrap();
    let mut new=Sdk::start(rotated,State::open(&path).unwrap(),&s2,&auth,"lab",1).unwrap();
    assert_eq!(sdk.sign_document("alice",b"stale"),Err(SdkError::StalePolicy));
    assert!(Sdk::start(MemoryBackend::default(),State::open(&path).unwrap(),&s,&auth,"lab",1).is_err());
    let wire2=new.sign_document("alice",b"rotated").unwrap();
    assert_eq!(u64::from_be_bytes(wire2[8..16].try_into().unwrap()),3);
    assert_eq!(new.verify_document("alice",&wire2).unwrap(),b"rotated");
    assert!(new.verify_document("alice",&next).is_err());
}
#[test]
fn policy_authority_tampering_limits_and_equivocation(){
    let t=Temp::new();let path=t.0.join("state.db");
    let a=PolicyAuthority::generate();let auth=a.public_key();
    let mut b=MemoryBackend::default();let mut p=policy(b.generate_key("alice-v1").unwrap());
    let s=a.issue(&p).unwrap();
    assert!(s.verify(&PolicyAuthority::generate().public_key(),"lab",1).is_err());
    assert!(s.verify(&auth,"other",1).is_err());assert!(s.verify(&auth,"lab",2).is_err());
    let mut bad=s.clone();bad.envelope[61]^=1;assert!(bad.verify(&auth,"lab",1).is_err());
    let mut sdk=Sdk::start(b,State::initialize(&path).unwrap(),&s,&auth,"lab",1).unwrap();
    assert_eq!(sdk.sign_document("alice",&[0;65]),Err(SdkError::Limit));
    let mut w=sdk.sign_document("alice",b"x").unwrap();w[61]^=1;
    assert!(sdk.verify_document("alice",&w).is_err());
    p.max_payload=32;let equiv=a.issue(&p).unwrap();
    assert!(Sdk::start(MemoryBackend::default(),State::open(&path).unwrap(),&equiv,&auth,"lab",1).is_err());
    p.identities.push(p.identities[0].clone());assert!(a.issue(&p).is_err());
}
#[test]
fn concurrent_receivers_admit_once(){
    let t=Temp::new();let path=t.0.join("state.db");
    let a=PolicyAuthority::generate();let auth=a.public_key();
    let mut b=MemoryBackend::default();let p=policy(b.generate_key("alice-v1").unwrap());let s=a.issue(&p).unwrap();
    let mut sender=Sdk::start(b,State::initialize(&path).unwrap(),&s,&auth,"lab",1).unwrap();
    let w=sender.sign_document("alice",b"race").unwrap();
    let results=std::thread::scope(|scope|{
        let jobs:Vec<_>=(0..2).map(|_|scope.spawn(||{
            let mut receiver=Sdk::start(MemoryBackend::default(),State::open(&path).unwrap(),&s,&auth,"lab",1).unwrap();
            receiver.verify_document("alice",&w)
        })).collect();
        jobs.into_iter().map(|j|j.join().unwrap()).collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|r|r.is_ok()).count(),1);
    assert_eq!(results.iter().filter(|r|**r==Err(SdkError::Replay)).count(),1);
}
