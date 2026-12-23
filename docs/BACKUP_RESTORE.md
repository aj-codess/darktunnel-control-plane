# Backup and restore

What to back up: the PostgreSQL database **and** the signing key (`SIGNING_KEY_FILE`, stored in your secrets manager — not in the DB, not in the same backup bucket unencrypted), plus `.env` secrets (`PAIRING_PEPPER`, `CSRF_SECRET`; losing the pepper invalidates only unclaimed pairing codes).
```bash
export DATABASE_URL=postgres://...            # source
scripts/backup.sh backups/dt.dump             # pg_dump custom format + sha256
scripts/restore-test.sh backups/dt.dump postgres://admin@host/postgres   # restores into a scratch DB, compares row counts per table, drops the scratch DB
```
`restore-test.sh` was executed in the authoring sandbox against a seeded database (users, audit events, signing key) and passed. Schedule it (e.g. weekly) against a recent dump; a backup that was never restored is not a backup.
Real restore: create an empty database, `pg_restore --no-owner --dbname <url> dump`, start the control plane (migrations are idempotent and checksum-verified; `npm run migrate`). Control events/nonces/rate-limit rows are ephemeral; hosts re-sync via the next heartbeat. Sessions reported before the backup that no longer exist on hosts become `lost` through heartbeat reconciliation.
Retention: encrypt dumps at rest (they contain password hashes and refresh-token hashes) and apply a retention period consistent with your privacy policy; audit events are never pruned automatically.
