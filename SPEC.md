# B27-PQC-128 protocol draft v1
All integers are big endian. No optional signatures, negotiation, or fallback.
Wire = ASCII B27PQC (6 bytes) || version 01 || suite 01 || sequence u64 ||
frame length u32 || B27N mode-0 frame || ML-DSA-65 signature (3309 bytes) ||
SLH-DSA-SHA2-128s signature (7856 bytes).
B27N frame is provided by the pinned upstream B27 Rust library; 41 bytes
overhead. Only mode 0 is accepted. Payload limit 1 MiB. Exact byte semantics:
no Unicode normalization, transliteration, compression or silent repair.
Public key encoding: ML-DSA-65 (1952 bytes) || SLH-DSA (32 bytes).
Both signatures cover identical transcript:
ASCII B27-PQC-128/v1/hybrid-and followed by NUL || context length u8 ||
context (1..255 bytes, caller-provided) || full trusted public key encoding ||
unsigned wire (header and frame).
The verifier MUST obtain both trusted public keys and expected context/sequence
externally. It MUST verify both signatures before passing the frame to B27.
Replay prevention requires durable application-side sequence tracking; this
stateless SDK alone does not prevent replays. No secret persistence.
The 80-symbol display fingerprint is SHA-256 of encoded public keys, each
big-endian 16-bit word represented as five base27 digits (a-z, space).
It is not a trust anchor. Trit map: digit d -> (floor(d/9)-1,
floor(d/3)%3-1, d%3-1). Encoding adds no security.
Future suites require a new reviewed version and externally authorized
migration; unknown identifiers are rejected. No automatic downgrade.
