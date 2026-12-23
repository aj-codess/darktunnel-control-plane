#!/usr/bin/env bash
# Logical backup of the control-plane database (custom format, compressed). Usage: scripts/backup.sh [outfile]
# Needs pg_dump and DATABASE_URL. The signing key is NOT in the database: back it up separately (secrets manager).
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL is required}"
OUT=${1:-backups/darktunnel-$(date -u +%Y%m%dT%H%M%SZ).dump}
mkdir -p "$(dirname "$OUT")"; umask 077
pg_dump --format=custom --no-owner --no-privileges --file "$OUT" "$DATABASE_URL"
sha256sum "$OUT" > "$OUT.sha256"
echo "Wrote $OUT ($(du -h "$OUT" | cut -f1))"
