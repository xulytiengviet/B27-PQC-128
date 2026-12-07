export const scenarios={2025:{clock:"< 07 ngày",description:"Ước tính 2025: dưới 1 triệu qubit vật lý nhiễu, dưới một tuần."},2019:{clock:"≈ 08 giờ",description:"Ước tính 2019: 20 triệu qubit vật lý nhiễu, khoảng 8 giờ."}};
export function hashRows(mode){return [256,384,512].map(n=>({name:"SHA-"+n,classical:mode==="collision"?n/2:n,quantum:mode==="collision"?n/3:n/2}));}
const rules=[
 ["RSA",/\b(?:RSA(?:[-_ ]?\d{3,4})?|rsa::|RsaPublicKey|RsaPrivateKey|RSASSA|RSA-PSS)\b/i,"Shor / cao","Thay ký số bằng ML-DSA/SLH-DSA; thay thiết lập khóa bằng ML-KEM hoặc hybrid chuẩn giao thức."],
 ["ECC/DH",/\b(?:ECDSA|ECDH|Ed25519|X25519|secp256k1|P-256|Diffie[- ]Hellman)\b/i,"Shor / cao","Lập kế hoạch chuyển đổi PQC; không tự động sửa giao thức."],
 ["SHA-1/MD5",/\b(?:SHA[-_ ]?1|MD5)\b/i,"Cổ điển / cao","Loại bỏ trong ứng dụng cần chống va chạm; dùng SHA-2/SHA-3 phù hợp."],
 ["SHA-256",/\b(?:SHA[-_ ]?256|Sha256)\b/i,"Phụ thuộc mục đích","Tiền ảnh Grover lý tưởng ~128 bit truy vấn; xem xét SHA-384/512 nếu hồ sơ yêu cầu. Không tự ý đổi hash nội bộ PQC."],
 ["SHA-384/512",/\b(?:SHA[-_ ]?(?:384|512)|Sha384|Sha512)\b/i,"Kiểm kê","Xác định vai trò hash, HMAC hoặc chữ ký; không kết luận an toàn chỉ từ tên."],
 ["AES",/\bAES(?:[-_ ]?(?:128|192|256))?\b/i,"Kiểm kê","AES không bị Shor phá; đánh giá mode, nonce, key size và yêu cầu ứng dụng."],
 ["PQC",/\b(?:ML[-_ ]?KEM|ML[-_ ]?DSA|SLH[-_ ]?DSA|ml_kem\d*|ml_dsa\d*|slh_dsa|MlDsa\d*|Sha2_128s|Kyber|Dilithium|SPHINCS)\b/i,"Ứng viên PQC","Kiểm tra biến thể FIPS, tham số, phiên bản thư viện, ACVP và side-channel."]
];
export function scanText(s){if(typeof s!=="string"||s.length>1048576)throw Error("Giới hạn nguồn");const findings=[];let line=0;for(const t of s.split(/\r?\n/)){line++;for(const [algorithm,re,risk,recommendation] of rules){if(re.test(t)){findings.push({line,algorithm,risk,recommendation});if(findings.length===500)return {findings,truncated:true};}}}return {findings,truncated:false};}
export function validHost(s){return typeof s==="string"&&s.length<=253&&s.includes(".")&&s.split(".").every(x=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(x));}
export function stats(samples){const s=[...samples].sort((a,b)=>a-b);if(!s.length||s.some(x=>!Number.isFinite(x)||x<0))throw Error("Invalid samples");return {median:(s[Math.floor((s.length-1)/2)]+s[Math.floor(s.length/2)])/2,min:s[0],max:s[s.length-1],n:s.length};}
export function validateReport(doc){if(!doc||doc.schema!=="b27-lab-bench/v1"||!Array.isArray(doc.results)||doc.results.length>1000)throw Error("Unsupported report");return doc.results.map(r=>{if(!r||typeof r.provider!=="string"||typeof r.algorithm!=="string"||typeof r.operation!=="string"||![r.provider,r.algorithm,r.operation].every(x=>x.length>0&&x.length<=200)||!Array.isArray(r.samples_ms)||r.samples_ms.length<1||r.samples_ms.length>100||typeof r.ok!=="boolean")throw Error("Invalid row");return {...r,...stats(r.samples_ms)};});}
