# Contract notes (control-plane builder)

The `contract/` folder is frozen and was not edited. Where it is ambiguous, inconsistent or wrong, this file records the decision taken.

1. **Vector bug, `vectors/pairing_code.json`**: the case `IL0O1-ilo01` lists `normalized: "1100110011"`. Applying the stated rule (I,L→1; O→0) gives `1100111001` (`ilo01` → `11001`). The control plane implements the rule; the test asserts the rule-derived value for that single case. Please fix `generate.py`.
2. **Undocumented cross-cutting errors**: `openapi.yaml` omits 400/401/403/429 on many operations (e.g. `csrf_failed`, `origin_denied`, `rate_limited` on workspace endpoints). The control plane returns them with the standard `ErrorEnvelope`; the test client accepts any undocumented 4xx/5xx only if the body is a valid `ErrorEnvelope`.
3. **Operator visibility of `endpoint`**: CONTRACT.md §6 says operators see only the endpoint *flag*; `openapi.yaml` (`Device.endpoint`) says operators see the endpoint. Followed OpenAPI (operators get `endpoint`, viewers get `null`); `policy` and `fingerprint` are owner-only.
4. **`device.revoked` event delivery**: a revoked device's signed requests (including heartbeat) are rejected with 401 `device_revoked` (CONTRACT §6). That is the revocation signal hosts MUST honour. A `device.revoked` control event is still written to the outbox but cannot be delivered to a device that is already rejected; hosts must treat 401 `device_revoked` identically to the event.
5. **Endpoint URL normalisation**: the stored/returned `Endpoint.url` is `https://<lowercased-host>/` (path `/`, per the schema description). `ws_url` is `wss://<host>/v1/terminal`. The control plane rejects ports, userinfo, IP literals, `localhost`, non-`/` paths, query/fragment.
6. **Enrollment polling is idempotent**: `POST /host/devices/enroll` returns a freshly signed `dt-enroll+jwt` (10 min lifetime) on every poll after the claim, for as long as the device is not revoked. It is key-signed (`X-DT-Key`) and the supplied `device_id` must match that key.
7. **Pairing-code claim errors**: unknown code → 404 `not_found`; used → 409 `pairing_code_used`; expired → 410 `pairing_code_expired`; malformed (cannot normalise) → 400 `validation_failed`. Every failure counts toward 5 failed claims / 15 min / user → 429 `rate_limited`.
8. **Invitation expiry**: accepting an expired invitation → 410 `token_expired` (the only documented 410 code for non-pairing flows). Revoked-device invitations → 404.
9. **Reconnect/terminate visibility**: a session the caller cannot see (another user's session for an operator, or a device they lost access to) → 404, not 403; viewers → 403.
10. **Refresh concurrency**: replaying a just-rotated refresh token within 10 s (parallel tabs) → 401 `unauthenticated` without revoking the session; replay after 10 s → session family revoked + `auth.refresh_reuse` audit + 401 `session_expired`.
11. **Quota semantics**: per-device policy `max_sessions_per_user` is enforced per user on that device; `MAX_LIVE_SESSIONS_PER_USER` (default 10, CONTRACT §7) is an additional cross-device cap. `max_sessions_per_device` is per device. Live = `starting|active|detached`.
12. **Heartbeat on offline→online**: any valid heartbeat sets `online`. `live_session_ids` reconciliation requires two consecutive misses and sessions older than 30 s; a session in `terminating` that the host no longer has becomes `terminated`, otherwise `lost`.
13. **Authorize grace**: CP accepts consumption up to 10 s after grant `exp` (host verifies `exp` itself with ±5 s skew).
14. **`audit_events.subject_user_id`** column added (not in the original entity list) so `/me/audit-events` can show events about the account where the actor is another user or unauthenticated (e.g. failed logins). Audit metadata is filtered for keys that look secret-bearing.
15. **Rate limits are Postgres-backed fixed windows** (shared across instances); windows are aligned to wall-clock so up to 2× burst is possible across a boundary.
16. **Share invite for a non-existent email** → 404 `user_not_found` (enumeration trade-off documented in SECURITY.md; mitigated by owner-only access, reauth requirement and 20/hour rate limit).

## Integration findings
- Heartbeat reconciliation now marks a session that never reported `started` as `failed` (previously `lost`); `lost` is reserved for a PTY that existed and vanished. 62/62 tests still pass.
- Verified against the real host agent: see `integration/e2e.py` (24/24 checks).
