# Grant-signing key rotation

Hosts **pin** public keys in config (`trusted_signing_keys: [{kid, public_key}]`) and never auto-trust a key fetched from `/api/v1/signing-keys` (that endpoint is informational). The private key lives in `SIGNING_KEY_FILE` (PKCS8 PEM, mode 0600) or `SIGNING_KEY_B64` — never in the database; `signing_key_metadata` holds only kid/public key/status.

1. `npm run keys:generate -- --out secrets/signing-key-2.pem` → note the kid and the YAML snippet.
2. **Add the new public key to every host config first** (keep the old one) and restart/reload agents. Hosts now trust both.
3. Point `SIGNING_KEY_FILE` at the new key and restart the control plane. At boot the new key becomes `active` and the previous one `retiring` (still listed, no longer signs). Grants live ≤120 s, enrollment tokens ≤10 min, so overlap needs only minutes, but allow time for stragglers.
4. After the overlap: `npm run keys:retire -- <old-kid>` (marks `retired`; it is no longer listed and the control plane refuses to start signing with it again), then remove it from host configs.
Emergency (suspected key compromise): do step 1–3 immediately, remove the old key from hosts at once, retire it; all outstanding grants die with it (they are short-lived anyway).
`tests/security.test.ts` covers the overlap and retirement behaviour.
