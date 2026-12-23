#!/usr/bin/env python3
"""Generates deterministic cross-language vectors. Requires: pip install cryptography.
Ed25519 signatures are deterministic (RFC 8032), so output is reproducible byte-for-byte.
NOT for production use: seeds are public test values."""
import base64, hashlib, json, os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

OUT = os.path.dirname(os.path.abspath(__file__))
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def seed(label): return hashlib.sha256(b"darktunnel-contract-v1-test-seed:" + label.encode()).digest()
def key(label):
    sk = Ed25519PrivateKey.from_private_bytes(seed(label))
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pub
def fingerprint(pub):
    h = hashlib.sha256(pub).hexdigest()[:20]
    return " ".join(h[i:i+4] for i in range(0, 20, 4))
def jdump(o): return json.dumps(o, separators=(",", ":"), sort_keys=False).encode()
def jwt(header, claims, sk):
    si = b64(jdump(header)) + "." + b64(jdump(claims))
    return si + "." + b64(sk.sign(si.encode()))
def write(name, obj):
    with open(os.path.join(OUT, name), "w") as f: json.dump(obj, f, indent=2); f.write("\n")

DEVICE_ID = "22222222-2222-4222-8222-222222222222"
OTHER_DEVICE_ID = "33333333-3333-4333-8333-333333333333"
USER_ID = "44444444-4444-4444-8444-444444444444"
SESSION_ID = "55555555-5555-4555-8555-555555555555"
ISSUER = "https://cp.example.com"
IAT = 1800000000
NOW = 1800000030  # verifier clock for all vectors

# ---- request signature ----
dsk, dpub = key("device")
def canonical(method, path, ts, nonce, body):
    return "\n".join(["DT1", method, path, str(ts), nonce, hashlib.sha256(body).hexdigest()])
cases = []
for method, path, body, nonce in [
    ("POST", "/api/v1/host/devices/heartbeat", b'{"agent_version":"1.0.0","uptime_s":42}', "AAECAwQFBgcICQoLDA0ODw"),
    ("GET", "/api/v1/host/devices/enroll?x=1&y=a%20b", b"", "EBESExQVFhcYGRobHB0eHw"),
]:
    c = canonical(method, path, IAT, nonce, body)
    cases.append({"method": method, "path": path, "body": body.decode(), "timestamp": IAT, "nonce": nonce,
                  "body_sha256_hex": hashlib.sha256(body).hexdigest(), "canonical_string": c,
                  "signature": b64(dsk.sign(c.encode()))})
write("request_signature.json", {
    "description": "X-DT-Signature = b64url(Ed25519(device_priv, canonical_string)). Body hashed as exact raw bytes.",
    "device_seed_hex": seed("device").hex(), "device_public_key": b64(dpub), "fingerprint": fingerprint(dpub),
    "fingerprint_no_spaces": fingerprint(dpub).replace(" ", ""), "device_id": DEVICE_ID, "cases": cases})

# ---- grant jwt ----
csk, cpub = key("control-plane-signing")
wsk, _ = key("attacker-signing")
KID = "cp-2026-12"
claims = {"iss": ISSUER, "aud": "dt-host:" + DEVICE_ID, "sub": USER_ID, "jti": "dmVjdG9yLWp0aS0wMDAx", "iat": IAT, "nbf": IAT,
          "exp": IAT + 90, "device_id": DEVICE_ID, "user_id": USER_ID, "session_id": SESSION_ID, "kind": "initial",
          "cap": ["terminal.rw"], "role": "operator", "cols": 80, "rows": 24, "cwd": "/home/dtterm", "pv": 1}
hdr = {"alg": "EdDSA", "typ": "dt-grant+jwt", "kid": KID}
good = jwt(hdr, claims, csk)
def neg(name, token, reason): return {"name": name, "jwt": token, "expected_rejection": reason}
parts = good.split(".")
tampered_claims = dict(claims, role="owner")
tampered = parts[0] + "." + b64(jdump(tampered_claims)) + "." + parts[2]
negatives = [
    neg("expired", jwt(hdr, dict(claims, iat=IAT - 200, nbf=IAT - 200, exp=IAT - 110), csk), "expired"),
    neg("wrong_audience", jwt(hdr, dict(claims, aud="dt-host:" + OTHER_DEVICE_ID), csk), "wrong_audience"),
    neg("alg_none", b64(jdump({"alg": "none", "typ": "dt-grant+jwt", "kid": KID})) + "." + parts[1] + ".", "alg_not_allowed"),
    neg("wrong_signature", jwt(hdr, claims, wsk), "signature_invalid"),
    neg("bad_typ", jwt(dict(hdr, typ="JWT"), claims, csk), "bad_typ"),
    neg("tampered_payload", tampered, "signature_invalid"),
]
write("grant_jwt.json", {
    "description": "Verify with host config: trusted key {kid, public_key}, own device_id, issuer, now injected. Allowed skew 5 s. Positive vector must verify; each negative must be rejected with the named reason.",
    "now": NOW, "skew_s": 5, "issuer": ISSUER, "host_device_id": DEVICE_ID,
    "cp_signing_seed_hex": seed("control-plane-signing").hex(), "kid": KID, "public_key": b64(cpub),
    "header": hdr, "claims": claims, "jwt": good, "negative": negatives})

# ---- enroll jwt ----
ehdr = {"alg": "EdDSA", "typ": "dt-enroll+jwt", "kid": KID}
fp = fingerprint(dpub).replace(" ", "")
eclaims = {"iss": ISSUER, "aud": "dt-host:" + DEVICE_ID, "sub": DEVICE_ID, "owner_user_id": USER_ID, "device_key_fp": fp, "iat": IAT, "exp": IAT + 600}
write("enroll_jwt.json", {
    "description": "Host checks sig, typ, aud == dt-host:<device_id>, sub == device_id, device_key_fp == own fingerprint (no spaces), exp.",
    "now": NOW, "kid": KID, "public_key": b64(cpub), "device_public_key": b64(dpub), "claims": eclaims,
    "jwt": jwt(ehdr, eclaims, csk),
    "negative": [neg("wrong_fingerprint", jwt(ehdr, dict(eclaims, device_key_fp="0"*20), csk), "fingerprint_mismatch"),
                 neg("bad_typ", jwt(dict(ehdr, typ="dt-grant+jwt"), eclaims, csk), "bad_typ")]})

# ---- rotate proof ----
nsk, npub = key("device-rotated")
msg = "DT1-ROTATE\n" + DEVICE_ID + "\n" + b64(npub)
write("rotate_proof.json", {"device_id": DEVICE_ID, "new_seed_hex": seed("device-rotated").hex(), "new_public_key": b64(npub),
                            "message": msg, "new_key_proof": b64(nsk.sign(msg.encode()))})

# ---- pairing code ----
write("pairing_code.json", {
    "alphabet": "0123456789ABCDEFGHJKMNPQRSTVWXYZ",
    "description": "normalize(input) -> 10 canonical chars: uppercase, strip '-' and whitespace, map I,L->1 and O->0. Result must be 10 chars of the alphabet else invalid.",
    "cases": [
        {"input": "abcde-fghjk", "normalized": "ABCDEFGHJK", "valid": True},
        {"input": "ABCDE FGHJK", "normalized": "ABCDEFGHJK", "valid": True},
        {"input": "  7m3q9-x2v4t ", "normalized": "7M3Q9X2V4T", "valid": True},
        {"input": "IL0O1-ilo01", "normalized": "1100110011", "valid": True},
        {"input": "ABCDE-FGHJ", "normalized": "ABCDEFGHJ", "valid": False},
        {"input": "ABCDE-FGHJU", "normalized": "ABCDEFGHJU", "valid": False},
    ]})
print("vectors written")
