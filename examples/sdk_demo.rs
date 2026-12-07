use b27_pqc_128::sdk::*;
fn main()->Result<(),Box<dyn std::error::Error>>{
    let dir=std::env::temp_dir().join(format!("b27-sdk-demo-{}",std::process::id()));
    std::fs::create_dir(&dir)?;
    let result=(||->Result<(),Box<dyn std::error::Error>>{
        let a=PolicyAuthority::generate();
        let mut b=MemoryBackend::default();let pk=b.generate_key("lab-key")?;
        let p=Policy{schema:1,deployment:"demo".into(),revision:1,max_payload:4096,
            identities:vec![Identity{identity:"lab-user".into(),key_id:"lab-key".into(),
                public_key_hex:hex::encode(pk),intents:vec![Intent::Document]}]};
        let signed=a.issue(&p)?;
        let mut sdk=Sdk::start(b,State::initialize(dir.join("state.db"))?,&signed,&a.public_key(),"demo",1)?;
        let w=sdk.sign_document("lab-user","CVNSS4.0 — thử nghiệm SDK".as_bytes())?;
        let data=sdk.verify_document("lab-user",&w)?;
        println!("Verified: {}",String::from_utf8_lossy(&data));
        assert_eq!(sdk.verify_document("lab-user",&w),Err(SdkError::Replay));
        println!("Replay rejected; policy revision {}",sdk.policy_revision());Ok(())
    })();
    std::fs::remove_dir_all(&dir)?;result
}
