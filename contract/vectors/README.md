# vectors

Deterministic test vectors (Ed25519 is deterministic, so `python3 generate.py` reproduces them byte-for-byte).
All keys are PUBLIC TEST SEEDS — never use them outside tests. Regenerate: `pip install cryptography && python3 generate.py`.

| file | covers |
|---|---|
| `request_signature.json` | CONTRACT §3.2 canonical string + signature (POST with body; GET with query and empty body), fingerprint §3.1 |
| `grant_jwt.json` | grant JWT (positive) + 6 negatives; verifier **must inject `now`** (`1800000030`) and skew 5 s |
| `enroll_jwt.json` | enrollment JWT + negatives (`fingerprint_mismatch`, `bad_typ`) |
| `rotate_proof.json` | `DT1-ROTATE` proof for key rotation §3.6 |
| `pairing_code.json` | code normalization/validation §3.3 |

Negative rejection reason names (implementations should map their errors to these in tests):
`expired`, `wrong_audience`, `alg_not_allowed`, `signature_invalid`, `bad_typ`, `fingerprint_mismatch`.
Verification order is in CONTRACT §4. Cross-verified with PyJWT and Node `jose` (EdDSA).
