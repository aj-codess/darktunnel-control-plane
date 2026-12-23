# DarkTunnel Control Plane (Build 3)

Accounts, device registry and presence, sharing, terminal-session **authorization**, control events and audit.
It **never executes commands, never opens a shell on a host and never sees terminal bytes**; terminals run on the host agent and stream browser↔host through the tunnel. The control plane only signs short-lived, single-use, device-bound grants.

Stack: TypeScript, Node 22, Fastify 5, PostgreSQL 16, zod, `@node-rs/argon2` (Argon2id), Ed25519 via `node:crypto`, pino (redacted), nodemailer. Plain-SQL forward-only migrations. Contract: `contract/` (frozen, v1.0.0; see `CONTRACT_NOTES.md` for decisions on ambiguities).

## Quick start (development)
```bash
npm ci
./scripts/dev-pg.sh        # sandbox only: throwaway Postgres on 127.0.0.1:54329 (trust auth!). Or point DATABASE_URL at your own DB.
./scripts/dev-run.sh       # migrates, generates a dev signing key + secrets in .dev/, serves http://127.0.0.1:3000
```
`dev-run.sh` prints the host-agent `trusted_signing_keys` snippet; verification/reset e-mails are printed to the log (`MAIL_TRANSPORT=log`, refused in production).
Docker: `cp .env.example .env`, create `secrets/db_password` and `secrets/signing-key.pem`, then `docker compose run --rm migrate && docker compose up -d app` (see docs/DEPLOYMENT.md; the Docker build was **not** executed in the authoring sandbox).

## Scripts
| command | purpose |
|---|---|
| `npm run build` / `npm start` | compile to `dist/`, run |
| `npm run typecheck` / `npm run lint` | `tsc --noEmit` (strict), ESLint |
| `npm test` | vitest against a **real PostgreSQL** (`TEST_DATABASE_URL`, default `postgres://pgsuper@127.0.0.1:54329/postgres`; needs CREATEDB; each test file gets its own database cloned from a migrated template) |
| `npm run migrate` | apply migrations (`DATABASE_URL`); `AUTO_MIGRATE=true` does it at boot (dev only recommended) |
| `npm run keys:generate -- --out secrets/signing-key.pem` | new Ed25519 signing key (0600, refuses overwrite) + host config snippet |
| `npm run keys:list / keys:export / keys:retire -- <kid>` | key metadata (public only), host snippet, retire an old key |
| `scripts/backup.sh`, `scripts/restore-test.sh` | logical backup, restore-into-scratch-DB verification (docs/BACKUP_RESTORE.md) |

## Configuration
All via environment variables; see `.env.example` (placeholders only) and `src/config.ts`. In `NODE_ENV=production` startup is refused for: insecure cookies, `log`/`memory` mail transports, scaled rate limits, placeholder/short secrets, non-https web/CORS origins, wildcard CORS, missing signing key; Quick Tunnel endpoints default to disabled.

## Layout
```
src/app.ts routes/{account,devices,terminal,host,ops}.ts http.ts (auth, CSRF, signed-request verification)
src/services.ts (audit, access resolution, rate limits, revocation) crypto.ts keys.ts jobs.ts (sweeper) config.ts
migrations/001_init.sql   openapi/openapi.yaml (byte-identical to contract/, enforced by test)
tests/ (62+ tests, simulated host agent in tests/helpers/simulated-host.ts)
docs/  DEPLOYMENT SECURITY BACKUP_RESTORE UPGRADE_ROLLBACK_UNINSTALL KEY_ROTATION API SIMULATED_HOST
```

## What is and is not implemented
Implemented: every operation in `contract/openapi.yaml` (the test suite asserts operationId ↔ route parity and validates every response against the OpenAPI schemas). **Not implemented:** MFA/passkeys (`GET /me` reports `mfa.supported=false`), account administration (disabling users), a WebSocket control channel (events ride the heartbeat), horizontal-scale rate-limit tuning beyond the shared Postgres counters. See docs/SECURITY.md.
# darktunnel-control-plane
