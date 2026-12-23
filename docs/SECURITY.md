# Security notes and threat model

## Assets and trust
* Control plane = coordinator. It holds user accounts, device public keys, share grants, audit data and the grant-signing private key. It holds **no** host credentials, SSH keys or terminal data and has no code path that executes commands or relays terminal bytes (test: schema contains no input/output/transcript columns; event reports with extra fields are rejected).
* A tunnel URL is routing metadata, never a credential. Access requires a valid grant that the **host** verifies independently (signature, audience, expiry, single use via `authorize`).
* Browsers and hosts are untrusted inputs. Every operation re-checks ownership/share/role server-side (IDOR → 404 for unrelated resources, 403 for insufficient role).

## Controls implemented
| area | control |
|---|---|
| Passwords | Argon2id (m=19456 KiB, t=2, p=1); uniform timing for unknown users; generic responses on register/reset/resend (no enumeration); lockout 10 failures/15 min per account+IP; per-IP login/register limits |
| Sessions | opaque 256-bit tokens, only SHA-256 stored; access 15 min; refresh rotation with reuse detection (10 s parallel-tab grace) revoking the family; HttpOnly+Secure+SameSite cookies; refresh cookie scoped to `/api/v1/auth`; revoke on password change/reset; reauth (5 min) for sharing, revocation, password change |
| CSRF/CORS | double-submit token **HMAC-bound to the login session** + Origin allow-list on every state-changing request; strict CORS allow-list with credentials; no wildcard |
| Device identity | Ed25519 key generated on the host; every `/host/*` request signed (method, exact path+query, timestamp ±60 s, nonce replay store in Postgres for 300 s, body hash); pairing codes 50-bit Crockford, 5 min TTL, stored as HMAC-SHA256 with a server pepper, single-use via atomic UPDATE, rate-limited, never logged; fingerprint shown in preview to defeat code-swapping; key rotation with proof of possession |
| Grants | EdDSA JWT only (typ `dt-grant+jwt`), ≤120 s (default 90), bound to issuer/audience(device)/user/session/kind/role/cols/rows/cwd/policy version, single use consumed atomically at `authorize` with live re-check of user status, share validity, session ownership, quota; revoked on share/device revocation; only `jti` rows stored, never the token |
| Revocation | share revoke/expiry → grants revoked, `starting` sessions ended, live sessions `terminating` + `session.terminate` events (delivered ≤5 s while sessions exist); device revoke → sessions ended, host rejected with 401 `device_revoked` |
| Input | zod strict schemas (unknown fields rejected), body limits (256 KiB; 64 KiB host), endpoint URL policy (https only, no IP/localhost/ports/paths/userinfo; provider↔domain match), UUID path params |
| Logging | pino redaction + request serializer (no headers/bodies/query); tests assert no passwords/tokens/cookies/codes/grants in logs or audit metadata; audit metadata filter drops secret-looking keys |
| Config | production refuses insecure settings; signing key file must be 0600 in production; secrets only from env/files |
| Container | non-root uid 10001, read-only rootfs, caps dropped, no DB port published |

## Limitations / not implemented (be explicit)
* **No MFA/passkeys** (reported accurately via `/me`); recovery = e-mail password reset. Add before exposing to untrusted users.
* No admin console / account disable endpoint (the `disabled` status is enforced if set in SQL).
* User enumeration trade-off: `POST /devices/{id}/shares` returns 404 `user_not_found` for unknown e-mails (owner-only, reauth, 20/hour).
* Rate limits are fixed windows in Postgres (burst up to 2× at boundaries; DB write per request on limited routes). Put a WAF/proxy limit in front for volumetric abuse.
* `revoked` hosts learn of revocation via 401 only (CONTRACT_NOTES #4). Offline hosts keep established sessions per *host* policy (`offline_reconnect_grace_s`); the control plane cannot reach a host that is offline.
* Small-order Ed25519 public keys other than all-zero are not rejected (they only let a key holder impersonate itself).
* Control-plane compromise = ability to mint grants for any device. Mitigations: protect/rotate the signing key (docs/KEY_ROTATION.md), hosts enforce their own quotas/shell/cwd policy and local kill switch, minimal blast radius (no shell credentials).
* Docker artifacts, SMTP delivery and TLS termination were not exercised in the authoring sandbox.
