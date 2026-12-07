"""Generate declared CBOM and resolved Cargo SBOM, not scanner certification."""
import json,sys,hashlib,pathlib
meta=json.load(open(sys.argv[1],encoding="utf-8"))
out=pathlib.Path(sys.argv[2]);out.mkdir(parents=True,exist_ok=True)
packages={p["id"]:p for p in meta["packages"]}
root=meta["resolve"]["root"]
def comp(p):
    return {"type":"library","bom-ref":p["id"],"name":p["name"],"version":p["version"],
            "properties":[{"name":"b27:cargo-source","value":p.get("source") or "workspace"}]}
def bom():
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"component":comp(packages[root])}}
sb=bom();sb["components"]=[comp(p) for k,p in sorted(packages.items()) if k!=root]
sb["dependencies"]=[{"ref":n["id"],"dependsOn":sorted(n["dependencies"])} for n in meta["resolve"]["nodes"]]
cb=bom();cb["components"]=[]
for name,primitive,params,standard,provider in [
 ("ML-DSA-65","signature","65","FIPS 204","ml-dsa"),
 ("SLH-DSA-SHA2-128s","signature","SHA2-128s","FIPS 205","slh-dsa"),
 ("SHA-256","hash","256","FIPS 180-4","sha2"),
]:
    cb["components"].append({"type":"cryptographic-asset","bom-ref":"crypto:"+name,
        "name":name,"cryptoProperties":{"assetType":"algorithm",
        "algorithmProperties":{"primitive":primitive,"parameterSetIdentifier":params}},
        "properties":[{"name":"b27:standard","value":standard},{"name":"b27:provider","value":provider},
        {"name":"b27:validation","value":"not CMVP validated"}]})
cb["dependencies"]=[{"ref":root,"dependsOn":[c["bom-ref"] for c in cb["components"]]}]
for name,doc in [("sdk.sbom.cdx.json",sb),("sdk.cbom.cdx.json",cb)]:
    (out/name).write_text(json.dumps(doc,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
