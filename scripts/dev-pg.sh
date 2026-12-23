#!/usr/bin/env bash
# SANDBOX/DEV ONLY: start a throwaway local PostgreSQL 16 on 127.0.0.1:54329 with *trust* auth, as an unprivileged user.
# Idempotent. Never use this configuration for anything but local development/testing.
set -euo pipefail
PGBIN=${PGBIN:-/usr/lib/postgresql/16/bin}
PGUSER_OS=${PGUSER_OS:-pgtest}
PGHOME=$(getent passwd "$PGUSER_OS" | cut -d: -f6 || true)
PORT=${PG_PORT:-54329}
if [ "$(id -u)" -eq 0 ]; then
  id "$PGUSER_OS" >/dev/null 2>&1 || useradd -m "$PGUSER_OS"
  PGHOME=$(getent passwd "$PGUSER_OS" | cut -d: -f6)
  exec su "$PGUSER_OS" -c "PGBIN=$PGBIN PG_PORT=$PORT PGUSER_OS=$PGUSER_OS bash $(readlink -f "$0")"
fi
PGHOME=${PGHOME:-$HOME}
DATA="$PGHOME/pgdata"; RUN="$PGHOME/run"
mkdir -p "$RUN"
if [ ! -f "$DATA/PG_VERSION" ]; then
  "$PGBIN/initdb" -D "$DATA" -U pgsuper --auth=trust -E UTF8 >/dev/null
fi
if ! "$PGBIN/pg_isready" -q -h 127.0.0.1 -p "$PORT"; then
  "$PGBIN/pg_ctl" -D "$DATA" -l "$PGHOME/pg.log" -o "-p $PORT -c listen_addresses=127.0.0.1 -c unix_socket_directories=$RUN -c fsync=off -c max_connections=200" -w start >/dev/null
fi
for db in darktunnel_dev; do
  "$PGBIN/psql" -h 127.0.0.1 -p "$PORT" -U pgsuper -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 \
    || "$PGBIN/createdb" -h 127.0.0.1 -p "$PORT" -U pgsuper "$db"
done
echo "PostgreSQL ready on 127.0.0.1:$PORT (user pgsuper, trust auth, sandbox only)"
echo "TEST_DATABASE_URL=postgres://pgsuper@127.0.0.1:$PORT/postgres"
