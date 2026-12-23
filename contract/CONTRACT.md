# DarkTunnel Contract v1 (FROZEN)

This document refines `00-SHARED_ARCHITECTURE_AND_CONTRACTS.md` into exact, testable
rules. All three repos (control-plane, host-agent, client-web) carry an identical copy of
the `contract/` directory. Any change requires: bump `CONTRACT_VERSION`, update
`openapi.yaml`, `ws-schemas/`, `vectors/`, and all three repos' contract tests.

`CONTRACT_VERSION = 1.0.0`   `WS_PROTOCOL = "dt.terminal.v1"`   `REQUEST_SIG_VERSION = "DT1"`

Authoritative machine-readable artifacts (this doc is the human explanation):
- `openapi.yaml`  — all HTTP endpoints, schemas, error codes.
- `ws-schemas/`   — JSON Schemas for terminal WS control messages, control-plane events, grant claims.
- `vectors/`      — deterministic cross-language test vectors (request signature, grant JWT).

## 0. Deviations from the original spec (deliberate, additive)

1. `POST /devices/pairing-codes` (user-facing in the outline) is replaced by the host-side
   `POST /host/devices/pairing-codes`, because the spec says the code is generated locally on the host.
2. Added: email verification / password reset endpoints, `reauth`, login-session management,
   invitations (accept/decline), workspaces, `GET /me/terminal-sessions`, audit listing, signing-key listing,
   `POST /devices/claim/preview`, `POST /host/terminal-sessions/{id}/authorize`, `POST /host/devices/rotate-key`.
3. Session status adds `lost` (host restarted/PTY gone) next to the six in the original spec.
4. Control events are delivered via the heartbeat response (durable outbox + ack). No WebSocket
   control channel in v1 (simpler, proxy-friendly). While a device has live sessions the control plane
   returns `next_heartbeat_in_s = 5`, bounding revoke/terminate latency to ~5 s.

## 1. Conventions

- Base path `/api/v1`. JSON UTF-8. Timestamps ISO-8601 UTC strings (`2026-12-19T10:33:00Z`). IDs are UUIDv4 strings.
- Binary values in JSON/headers/JWT are **base64url without padding**.
- Error envelope (all non-2xx):
  `{"error":{"code":"<snake_case>","message":"<safe text>","request_id":"<id>","details":{...}?}}`
  `X-Request-Id` response header always set; accept inbound `X-Request-Id` (<=64 chars, `[A-Za-z0-9._-]`) else generate.
- Pagination for lists: query `limit` (1–100, default 50) and `cursor` (opaque); response `{"items":[...],"next_cursor":string|null}`.
- IDOR rule: a resource the caller has **no relationship with → 404 `not_found`**. A resource the caller can see but
  lacks the role for → 403 `forbidden`.
- Idempotency: `Idempotency-Key` header (<=64 chars) honored on `POST /devices/claim` and `POST /devices/{id}/shares`;
  same key+user+same body → replay original response; same key + different body → 409 `idempotency_conflict`. Retained 24 h.

### Error codes and statuses
| status | code |
|---|---|
| 400 | `validation_failed` (details.fields: {field: message}), `bad_request` |
| 401 | `unauthenticated`, `session_expired`, `invalid_credentials`, `signature_invalid`, `timestamp_skew`, `replayed_request`, `device_revoked`, `device_unknown` |
| 403 | `forbidden`, `email_not_verified`, `account_locked` (Retry-After), `reauth_required`, `csrf_failed`, `origin_denied` |
| 404 | `not_found`, `user_not_found` (share invite target does not exist) |
| 409 | `conflict`, `idempotency_conflict`, `already_shared`, `device_offline`, `endpoint_unavailable`, `pairing_code_used`, `grant_already_consumed`, `session_not_active` |
| 410 | `pairing_code_expired`, `token_expired` |
| 422 | `grant_denied` (host authorize refused; details.reason) |
| 429 | `rate_limited` (Retry-After header), `quota_exceeded` (details.scope = user|device) |
| 500/503 | `internal_error`, `not_ready` |

## 2. User authentication (browser)

Cookies (all `Path=/api/v1` unless noted; `Secure` unless `COOKIE_SECURE=false` for local dev only):
- `dt_access`  HttpOnly, SameSite=Strict(configurable Lax). Opaque random 32-byte token, lifetime 15 min. CP stores SHA-256 in `user_access_tokens`-equivalent or derives from `user_sessions`; implementation choice, but must be revocable immediately by session revoke.
- `dt_refresh` HttpOnly, Path=`/api/v1/auth`, lifetime 14 days sliding up to 30 days absolute. **Rotated on every `/auth/refresh`**; reuse of a rotated token revokes that session family (session_expired + audit `auth.refresh_reuse`).
- `dt_csrf`    NOT HttpOnly, Path=/, random 32 bytes. Double-submit: every state-changing request authenticated by cookie must send `X-CSRF-Token` equal to the cookie, else 403 `csrf_failed`.
- Additionally, if an `Origin` header is present on any state-changing request it must be in `CORS_ALLOWED_ORIGINS` else 403 `origin_denied`.
- Login requires verified email (403 `email_not_verified`). Account lock: 10 failures / 15 min per account+IP → 403 `account_locked`.
- **Reauth**: `POST /auth/reauth {password}` marks the login session fresh for 5 minutes. Sensitive endpoints
  (create/delete share, revoke device, transfer ownership [not in v1], change password, revoke-all-sessions) return 403
  `reauth_required` when not fresh.
- Responses never reveal whether an email exists on register-duplicate (return 202-style generic) / password-reset request.
  Register returns `201 {user}`; if email exists it still returns 201 with a placeholder user object (random id, `email_verified:false`) and emails the existing owner a notice. Verification is via emailed token (`POST /auth/verify-email {token}`), tokens single-use, 24 h, stored hashed.
- Mail transport: `smtp` or `log` (dev only; `log` prints the verification URL **only when `NODE_ENV!=production`**). 
- MFA/passkeys: NOT implemented in v1. `GET /me` returns `mfa: {enabled:false, supported:false}`. Document accurately.
- Argon2id: m=19456 KiB, t=2, p=1 minimum (OWASP baseline).

## 3. Device enrollment and device authentication

### 3.1 Device key
Ed25519 keypair generated on host. Public key = 32 raw bytes, base64url. **Fingerprint** = first 20 hex chars of
SHA-256(raw public key bytes), displayed as 5 groups of 4 (`ab12 cd34 ef56 7890 1234`). Host shows it locally; CP preview shows it; user compares.

### 3.2 Signed request scheme (all `/host/*` endpoints)
Headers:
- `X-DT-Device: <device_id>`   (enrolled devices)   — OR —   `X-DT-Key: <public_key b64url>` (only for `POST /host/devices/pairing-codes`, and `POST /host/devices/enroll`)
- `X-DT-Timestamp: <unix seconds, integer>`  (server accepts |now − ts| ≤ 60 s)
- `X-DT-Nonce: <b64url, 16–32 random bytes>`  (single use per device/key; CP rejects replays for 300 s → 401 `replayed_request`)
- `X-DT-Signature: <b64url Ed25519 signature>`

Signature input (UTF-8 string, `\n` separators, no trailing newline):
```
DT1
<HTTP METHOD UPPERCASE>
<path including /api/v1 prefix and exact query string, e.g. /api/v1/host/devices/heartbeat>
<timestamp>
<nonce>
<lowercase hex SHA-256 of the exact raw request body bytes; empty body => SHA-256 of empty string>
```
`vectors/request_signature.json` has the canonical example. The CP must verify against the stored device public key
(or the key in `X-DT-Key` for pre-enrollment) and, for enrolled devices, reject `revoked` devices with 401 `device_revoked`.
Body size limit for host endpoints: 64 KiB.

### 3.3 Pairing flow
1. Host generates key + code. **Code format**: 10 chars from Crockford base32 alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), displayed as `XXXXX-XXXXX`; server normalizes (uppercase, strips `-`/spaces, maps I/L→1, O→0). ~50 bits. TTL 5 min. Single use.
2. Host → `POST /host/devices/pairing-codes` (signed with `X-DT-Key`) body `{public_key, code, platform, hostname, agent_version}`. CP stores `HMAC-SHA256(PAIRING_PEPPER, code)` only, creates device row `status=pending`, returns `{device_id, expires_at}`. Rate limit per IP (5/min) and per public key (3/hour). Calling again with the same key while pending replaces the previous code. A key already bound to a non-pending device → 409 `conflict`.
3. Host polls `POST /host/devices/enroll` (signed with `X-DT-Key`) body `{device_id}` → `{status:"pending"}` | `{status:"expired"}` (410 `pairing_code_expired`) | `{status:"enrolled", enrollment:"<JWT typ dt-enroll+jwt>"}`. Poll interval 3 s while waiting.
4. User → `POST /devices/claim/preview {pairing_code}` → `{platform, hostname, agent_version, fingerprint, expires_at}` (rate limited; auth required; no consume). Then `POST /devices/claim {pairing_code, name}` → 201 `Device` with role owner. Single-use enforced by atomic `UPDATE … WHERE consumed_at IS NULL AND expires_at>now()`. Wrong/expired/used code → 404 `not_found` for unknown, 410 `pairing_code_expired`, 409 `pairing_code_used` (same generic status for unknown to avoid oracle: unknown ⇒ 404). Rate limit: 10/min/user, 30/min/IP, and 5 failed claims/15 min per user → 429.
5. Host receives enrollment JWT, verifies signature with pinned CP key, checks `aud == dt-host:<device_id>`, `device_key_fp` matches, stores `device_id`. From now on authenticates with `X-DT-Device`.
Pairing codes/public keys never appear in logs (log only first 8 chars of fingerprint hash if needed).

### 3.4 Heartbeat
`POST /host/devices/heartbeat` body:
```
{ "agent_version":"1.0.0","uptime_s":1234,"policy_version_seen":3,
  "ack_event_ids":[12,13],
  "health":{"control":"ok","tunnel":"up|down|starting|disabled","gateway":"up|down","remote_access":"enabled|disabled"},
  "active_session_count":2,
  "live_session_ids":["<uuid>",...] }   // <=200
```
Response: `{"server_time":"…","next_heartbeat_in_s":30|5,"policy":DevicePolicy,"events":[ControlEvent,...]}` (policy always included, with `version`).
Presence: CP sets `last_seen_at=now`, `status=online`; background job marks `offline` when `now−last_seen_at > 90 s`.
Reconciliation: terminal_sessions in `starting|active|detached` for that device that are missing from `live_session_ids` for two consecutive heartbeats (and are older than 30 s) → `lost` (audit `session.lost`).

### 3.5 Endpoint metadata
`PATCH /host/devices/{deviceId}/endpoint` body `{url, provider}`; `provider ∈ quick_tunnel | named_tunnel`.
CP validation: scheme `https`, no userinfo, no port (or 443), hostname is DNS name (no IP literal, no `localhost`, no trailing dots), path must be `/`, hostname ≤ 253.
`quick_tunnel` ⇒ hostname matches `^[a-z0-9-]+\.trycloudflare\.com$`; `named_tunnel` ⇒ hostname must be a subdomain of one of `ENDPOINT_ALLOWED_DOMAINS` (CP config). CP sets `dev_only=true` for quick_tunnel itself. The endpoint is routing metadata, never authorization. WS URL is derived: `wss://<host>/v1/terminal`.

### 3.6 Key rotation
`POST /host/devices/rotate-key` signed by CURRENT key (`X-DT-Device`) body `{new_public_key, new_key_proof}` where `new_key_proof = Ed25519_sign(new_private_key, "DT1-ROTATE\n"+device_id+"\n"+new_public_key)`. CP swaps key atomically; old key rejected after. Audit `device.key_rotated`.

### 3.7 Control events (CP → host, via heartbeat response)
`ControlEvent = {id:int, type, created_at, data:{}}`. Types:
- `device.revoked` `{reason}` — host MUST wipe credentials, stop gateway, kill all sessions, enter `revoked` state.
- `session.terminate` `{session_id, reason}` — kill that session.
- `grants.revoke_user` `{user_id, reason}` — kill all sessions initiated by user, deny their attach/reconnect (until a later grant issued after `revoked_at`; host also learns this authoritatively from `authorize`).
- `policy.refresh` `{}` — informational; policy is in every heartbeat response anyway.
Delivery: at-least-once. Host acks by listing ids in next heartbeat's `ack_event_ids`. Handlers must be idempotent. CP re-sends unacked events every heartbeat.
CP never sends commands, executables, shell strings, or arbitrary config.

### 3.7a DevicePolicy
`{version:int, max_sessions_per_user:int, max_sessions_per_device:int, idle_timeout_s:int, max_session_s:int, detach_grace_s:int, offline_reconnect_grace_s:int}`
Defaults: 10, 20, 1800, 43200, 300, 300. Owner can PATCH within CP hard bounds. **Host config values are ceilings**: effective = min(host_config, policy). Host enforces independently.

## 4. Grants (CP → browser → host)

JWT compact JWS, alg `EdDSA` only (reject `none`, HS*, RS*, ES*), header `{alg:"EdDSA", typ:"dt-grant+jwt", kid}`. Claims:
```
iss  = CP issuer string (config ISSUER, e.g. "https://cp.example.com")
aud  = "dt-host:<device_id>"
sub  = <user_id>
jti  = <128-bit random b64url>       // THE nonce; single use
iat, nbf, exp                         // exp-iat <= 120 s (default 90 s), nbf = iat
device_id, user_id (== sub), session_id
kind = "initial" | "reconnect"
cap  = ["terminal.rw"]                // viewers never get a grant
role = "owner" | "operator"
cols, rows (ints 1..500 / 1..200)
cwd? (string <=1024, requested working dir; host validates against allowed roots)
pv   = policy version at issue time
```
Host verification order: size ≤ 4 KiB → header typ/alg/kid in pinned set → signature → iss → aud == own device → exp/nbf (±5 s skew) → claim shapes → kind matches message → local jti replay cache (reject reuse; cache retention ≥ exp+skew, bounded) → `POST /host/terminal-sessions/{sessionId}/authorize` with `{jti, kind, user_id}` which atomically marks the jti consumed on CP and re-checks live authorization (user active, share active/not expired, device not revoked, session belongs to user, quota). New sessions are **never** authorized offline. Reconnect when CP unreachable: allowed only if (a) grant sig/claims valid, (b) session already exists locally and was authorized earlier, (c) `now − last_cp_contact ≤ offline_reconnect_grace_s`, (d) no local revocation marker for that user.
Initial grant → `POST /devices/{id}/terminal-grants` creates the `terminal_sessions` row (`starting`). Reconnect grant → `POST /terminal-sessions/{id}/reconnect-grants`, only for the initiating user and only for sessions in `starting|active|detached`.
Signing keys: Ed25519, `kid` = short id; `GET /api/v1/signing-keys` lists public keys; **hosts pin keys in their config** (`trusted_signing_keys: [{kid, public_key}]`) — they never auto-trust a fetched key. Rotation: add new key to host configs (overlap) → CP activates new key → later retire old. Private key from `SIGNING_KEY_FILE` (PEM/PKCS8, mode 0600) or `SIGNING_KEY_B64` env; never in DB. DB table `signing_key_metadata` holds kid/public/status only.

Enrollment JWT (`typ dt-enroll+jwt`): `iss, aud="dt-host:<device_id>", sub=<device_id>, owner_user_id, device_key_fp, iat, exp(iat+600)`.

## 5. Terminal WebSocket protocol `dt.terminal.v1`

Endpoint on host gateway (reached via tunnel): `wss://<endpoint-host>/v1/terminal`, subprotocol `dt.terminal.v1`.
Only `/v1/terminal` (WebSocket) and `GET /healthz` (`{"ok":true}`) are served. Strict `Origin` allowlist (host config) — missing/unknown Origin → HTTP 403 before upgrade.
**One WebSocket = one terminal session = one tab.**

Frames:
- **Text frame** = JSON control message: `{"v":1,"type":"<type>", ...}` ≤ 8 KiB.
- **Binary frame** = `[1 byte kind][payload]`. kind `0x01` input (client→host, ≤ 64 KiB payload); `0x02` output (host→client).
- Host also accepts JSON `{"v":1,"type":"terminal.input","data":"<utf-8 string>"}` (tooling convenience). Client uses binary.

Client → host: `terminal.attach {grant, cols, rows}` (MUST be first message, within 10 s), `terminal.resize {cols, rows}`, `terminal.detach {}`, `terminal.terminate {}`, `terminal.ping {t}`.
Host → client: `terminal.ready {session_id, cols, rows, shell, attached_as:"new"|"resumed", replay:{bytes:int, dropped_bytes:int}, limits:{max_input_bytes:65536}, server_time}`, `terminal.exit {exit_code:int|null, signal:string|null, reason}`, `terminal.error {code, message, fatal:bool}`, `terminal.pong {t}`. After `ready` the host first sends buffered replay output as `0x02` frames, then live output.
`reason ∈ exited | terminated | idle_timeout | max_duration | revoked | lost | detach_expired`.
WS error codes (in `terminal.error.code`): `invalid_message, grant_invalid, grant_expired, grant_replayed, forbidden, session_not_found, quota_exceeded, rate_limited, superseded, cp_unreachable, internal`.
WS close codes: 1000 normal, 1001 going away, 4400 bad request, 4401 auth failed, 4403 forbidden, 4408 attach timeout, 4409 superseded, 4429 rate/quota, 4500 internal. Host sends `terminal.error` (fatal) immediately before closing with the 44xx code.
Semantics:
- `terminal.detach`: PTY stays; session → `detached`; socket closes 1000. A dropped socket without detach also → `detached`. After `detach_grace_s` without reattach: terminate (`detach_expired`).
- `terminal.terminate`: kill PTY (SIGHUP, then SIGKILL after 3 s), send `terminal.exit`, close 1000. Only the attached initiating user can terminate via WS; owners terminate others via CP `session.terminate` event.
- Reattach with a valid reconnect grant while a socket is still attached ⇒ old socket gets `terminal.error{superseded,fatal}` + close 4409; new socket takes over.
- Output while attached: never dropped; bounded send queue + backpressure to PTY read. While detached: ring buffer (default 1 MiB); on overflow oldest bytes dropped and counted; `replay.dropped_bytes` reports it on reattach, and the client shows "older output unavailable".
- Input rate limit (default 1 MiB/s burst 256 KiB) → `rate_limited`, fatal on sustained abuse.
- Resize bounds cols 1..500, rows 1..200.
- Application ping from client every 20 s; host closes idle sockets lacking ping/traffic for 75 s (session → detached).
- Output is bytes. Client MUST feed bytes to xterm.js as `Uint8Array`; never HTML.

## 6. Roles/permissions matrix
| action | owner | operator | viewer |
|---|---|---|---|
| see device (status, name, platform, agent version, last_seen) | ✓ | ✓ | ✓ |
| see endpoint/provider/dev_only flag, policy | ✓ | ✓(endpoint flag only) | ✗ |
| create terminal grant | ✓ | ✓ | ✗ |
| list sessions on device | all | own | ✗ (403) |
| terminate session | any | own | ✗ |
| rename/policy/revoke device | ✓ | ✗ | ✗ |
| create/list/revoke shares | ✓ | ✗ | ✗ |
| list device audit events | ✓ | ✗ | ✗ |

Share lifecycle: `pending → active` (invitee accepts) | `declined` | `revoked` | `expired` (computed from `expires_at`). Only `active` and unexpired shares confer access. Invitee must have a verified account email matching `email` (case-insensitive). Revoking a share (any status) → emits `grants.revoke_user` + `session.terminate` for that user's live sessions on the device, marks outstanding unconsumed grants for that user+device revoked, audit `share.revoked`. Revoking a device: status `revoked`, all live sessions → `terminating`, `device.revoked` event, all grants revoked, subsequent host requests 401 `device_revoked`; pending pairing codes void.

## 7. Quotas (CP checks at grant issue; host enforces again)
10 live sessions/user (across devices), 20/device (policy-configurable within bounds). "Live" = `starting|active|detached`. `starting` rows with no host `started` report within 120 s → `failed`.

## 8. Audit event types (non-exhaustive, stable names)
`auth.register, auth.verify_email, auth.login_success, auth.login_failure, auth.logout, auth.refresh_reuse, auth.password_reset_requested, auth.password_changed, auth.reauth, auth.sessions_revoked, device.pairing_registered, device.claimed, device.renamed, device.policy_changed, device.revoked, device.key_rotated, device.endpoint_changed, share.invited, share.accepted, share.declined, share.revoked, grant.issued, grant.denied, grant.consumed, session.started, session.attached, session.detached, session.terminated, session.lost, session.failed, authz.denied`.
`outcome ∈ success | failure | denied`. `safe_metadata` never holds secrets, tokens, codes, grants, IPs beyond a coarse `/24`-truncated form (optional), or terminal data.

## 9. Workspaces (server-side metadata only)
`Workspace {id, name (1–80), device_id|null, tabs:[{id:uuid, label(<=80), cwd?(<=1024), session_id?:uuid}] (<=50), created_at, updated_at}`. No output/history. Opening a workspace never implies access; devices/grants are rechecked.

## 10. Operational endpoints
`GET /healthz` (liveness, no deps) and `GET /readyz` (DB reachable + signing key loaded) at root (not under /api/v1), return `{"status":"ok"}` only.
CP rate limits (defaults): login 10/min/IP + account lock; register 5/hour/IP; password reset 5/hour/IP+email; grant issue 30/min/user; reconnect grant 60/min/user; share create 20/hour/user; pairing 5/min/IP; host endpoints 600/min/device.
