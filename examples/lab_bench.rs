//! Native B27 core benchmark on synthetic data; emits importable JSON.
use b27_pqc_128::SigningKeys;
use std::time::Instant;
fn main(){
 let args:Vec<String>=std::env::args().collect();
 let n=args.get(1).and_then(|x|x.parse::<usize>().ok()).unwrap_or(3).clamp(1,10);
 let size=args.get(2).and_then(|x|x.parse::<usize>().ok()).unwrap_or(1024).clamp(1,65536);
 let data=vec![0x42;size];let mut k=vec![];let mut s=vec![];let mut v=vec![];let mut ok=true;let mut wire_size=0;
 for i in 0..n{
  let t=Instant::now();let keys=SigningKeys::generate();k.push(t.elapsed().as_secs_f64()*1000.);
  let pk=keys.public_keys();let ctx=b"lab/benchmark/v1";
  let t=Instant::now();let wire=keys.seal(ctx,i as u64,&data).expect("seal");s.push(t.elapsed().as_secs_f64()*1000.);
  wire_size=wire.len();
  let t=Instant::now();let result=pk.open(ctx,i as u64,&wire);v.push(t.elapsed().as_secs_f64()*1000.);
  ok &= result.as_deref()==Ok(data.as_slice());let mut bad=wire;bad[61]^=1;ok &= pk.open(ctx,i as u64,&bad).is_err();
 }
 let rows:Vec<_>=[("keygen",k),("seal",s),("open",v)].into_iter().map(|(op,samples)|serde_json::json!({
  "provider":concat!("B27 Rust ",env!("CARGO_PKG_VERSION")),"algorithm":"ML-DSA-65 + SLH-DSA-SHA2-128s",
  "operation":op,"samples_ms":samples,"ok":ok,"payload_bytes":size,"envelope_bytes":wire_size
 })).collect();
 println!("{}",serde_json::json!({"schema":"b27-lab-bench/v1","environment":format!("{} {}",std::env::consts::OS,std::env::consts::ARCH),"results":rows}));
 if !ok {std::process::exit(1);}
}
