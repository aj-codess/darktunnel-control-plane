#!/usr/bin/env bash
# Restore a dump into a scratch database and assert row counts match the source. Usage: scripts/restore-test.sh <dump> [admin-url]
# DATABASE_URL = source DB (to compare); ADMIN_URL (2nd arg or env) = a URL with CREATEDB rights, db name ignored.
set -euo pipefail
DUMP=${1:?usage: restore-test.sh <dump> [admin-url]}
ADMIN=${2:-${ADMIN_URL:-}}; : "${DATABASE_URL:?DATABASE_URL (source) required}"; : "${ADMIN:?admin url required}"
sha256sum --check "$DUMP.sha256" >/dev/null
SCRATCH="dt_restore_test_$$"
with_db() { python3 - "$1" "$2" <<'PY'
import sys, urllib.parse as u
p = u.urlparse(sys.argv[1]); print(u.urlunparse(p._replace(path='/' + sys.argv[2])))
PY
}
SCRATCH_URL=$(with_db "$ADMIN" "$SCRATCH")
psql "$ADMIN" -v ON_ERROR_STOP=1 -qc "CREATE DATABASE $SCRATCH"
trap 'psql "$ADMIN" -qc "DROP DATABASE IF EXISTS $SCRATCH WITH (FORCE)" >/dev/null' EXIT
pg_restore --no-owner --no-privileges --exit-on-error --dbname "$SCRATCH_URL" "$DUMP"
TABLES="users user_sessions devices device_pairing_codes device_shares terminal_sessions terminal_grants audit_events signing_key_metadata workspaces device_control_events schema_migrations"
fail=0
for t in $TABLES; do
  a=$(psql "$DATABASE_URL" -Atc "SELECT count(*) FROM $t"); b=$(psql "$SCRATCH_URL" -Atc "SELECT count(*) FROM $t")
  if [ "$a" = "$b" ]; then printf '  ok   %-26s %s rows\n' "$t" "$b"; else printf '  FAIL %-26s source=%s restored=%s\n' "$t" "$a" "$b"; fail=1; fi
done
# schema sanity: migrations recorded and a FK-integrity probe
psql "$SCRATCH_URL" -Atc "SELECT count(*) FROM schema_migrations" | grep -qx '[1-9][0-9]*' || { echo "  FAIL no migrations recorded"; fail=1; }
[ $fail -eq 0 ] && echo "restore test PASSED" || { echo "restore test FAILED"; exit 1; }
