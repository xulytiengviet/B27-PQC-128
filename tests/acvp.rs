//! Public ACVP sample verification, not an ACVP server session or certificate.
use serde_json::Value;
use std::{fs,path::Path};
fn bytes(v: &Value, field: &str) -> Vec<u8> {
    hex::decode(v[field].as_str().unwrap_or_else(|| panic!("missing {field}"))).unwrap()
}
fn read(p:&Path)->Value {
    let v:Value=serde_json::from_slice(&fs::read(p).unwrap()).unwrap();
    if v.is_array() { v.as_array().unwrap().iter().find(|x|x.get("testGroups").is_some()).unwrap().clone() } else { v }
}
#[test]
#[ignore = "requires pinned NIST ACVP sample files; mandatory in ACVP CI job"]
fn public_sigver_vectors() {
    let root=std::env::var("ACVP_ROOT").expect("ACVP_ROOT must point to NIST json-files");
    for (folder,parameter) in [("ML-DSA-sigVer-FIPS204","ML-DSA-65"),("SLH-DSA-sigVer-FIPS205","SLH-DSA-SHA2-128s")] {
        let base=Path::new(&root).join(folder);
        let prompts=read(&base.join("prompt.json"));
        let expected=read(&base.join("expectedResults.json"));
        let mut count=0; let mut good=0; let mut bad=0;
        for g in prompts["testGroups"].as_array().unwrap() {
            if !g["parameterSet"].as_str().is_some_and(|p|p.eq_ignore_ascii_case(parameter)) {continue;}
            // Only pure external FIPS signature API; do not claim coverage of prehash/internal modes.
            if g["signatureInterface"].as_str().is_some_and(|s|!s.eq_ignore_ascii_case("external")) {continue;}
            if g["preHash"].as_str().is_some_and(|s|!s.eq_ignore_ascii_case("pure")) {continue;}
            let eg=expected["testGroups"].as_array().unwrap().iter().find(|x|x["tgId"]==g["tgId"]).unwrap();
            for t in g["tests"].as_array().unwrap() {
                let e=eg["tests"].as_array().unwrap().iter().find(|x|x["tcId"]==t["tcId"]).unwrap();
                let pass=e["testPassed"].as_bool().unwrap();
                let pk=if t.get("pk").is_some(){bytes(t,"pk")}else{bytes(g,"pk")};
                let msg=bytes(t,"message");
                let sig=bytes(t,"signature");
                let ctx=if t.get("context").is_some(){bytes(t,"context")}else{vec![]};
                let actual=if parameter=="ML-DSA-65" {
                    use ml_dsa::{MlDsa65,VerifyingKey,EncodedVerifyingKey,Signature};
                    match (EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice()),Signature::<MlDsa65>::try_from(sig.as_slice())) {
                        (Ok(p),Ok(s))=>VerifyingKey::decode(&p).verify_with_context(&msg,&ctx,&s),
                        _=>false,
                    }
                } else {
                    use slh_dsa::{Sha2_128s,VerifyingKey,Signature};
                    match (VerifyingKey::<Sha2_128s>::try_from(pk.as_slice()),Signature::<Sha2_128s>::try_from(sig.as_slice())) {
                        (Ok(p),Ok(s))=>p.try_verify_with_context(&msg,&ctx,&s).is_ok(),
                        _=>false,
                    }
                };
                assert_eq!(actual,pass,"{} group {} case {}",parameter,g["tgId"],t["tcId"]);
                count+=1; if pass {good+=1;} else {bad+=1;}
            }
        }
        assert!(good>0 && bad>0,"No positive and negative vectors for {parameter}");
        println!("{parameter}: {count} vectors, {good} valid, {bad} invalid");
    }
}
