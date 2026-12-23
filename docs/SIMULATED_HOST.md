# Simulated host agent (test helper)

`tests/helpers/simulated-host.ts` is an **independent** implementation (it does not import `src/`) of the host side of the contract, used to exercise the control plane without the real agent:
pairing-code registration (key-signed) → user claim → enrollment poll (verifies the `dt-enroll+jwt`) → endpoint publish → heartbeat with event acks and `live_session_ids` → `authorize` of grants → session event reports → key rotation.
It signs requests exactly per CONTRACT §3.2; `tests/contract.test.ts` checks its canonical string and signatures against the vectors. Grant verification in tests uses `jose` (a different library from the server's `node:crypto` signer).
To drive a running dev server by hand, reuse the same canonical string: `DT1\nMETHOD\n/api/v1/path?query\nunix_ts\nnonce\nsha256hex(body)`, Ed25519-signed, base64url.
