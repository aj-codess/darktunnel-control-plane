#!/usr/bin/env bash
# DEVELOPMENT/SANDBOX ONLY. Starts the control plane on :3000 against the local dev Postgres (127.0.0.1:54329).
# Secrets are generated once into .dev/ (git-ignored); nothing here is usable in production
# (NODE_ENV=production refuses log mail, insecure cookies, scaled limits, placeholder secrets).
set -euo pipefail
cd "$(dirname "$0")/.."
./scripts/dev-pg.sh >/dev/null
umask 077; mkdir -p .dev
[ -f .dev/signing-key.pem ] || npx tsx src/scripts/keys.ts generate --out .dev/signing-key.pem >/dev/null
[ -f .dev/secrets.env ] || printf 'PAIRING_PEPPER=%s\nCSRF_SECRET=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .dev/secrets.env
set -a; . .dev/secrets.env; set +a
export NODE_ENV=development HOST=${HOST:-127.0.0.1} PORT=${PORT:-3000} LOG_LEVEL=${LOG_LEVEL:-info}
export DATABASE_URL=${DATABASE_URL:-postgres://pgsuper@127.0.0.1:54329/darktunnel_dev}
export ISSUER=${ISSUER:-http://localhost:${PORT}} SIGNING_KEY_FILE=$PWD/.dev/signing-key.pem
export WEB_BASE_URL=http://localhost:5173 CORS_ALLOWED_ORIGINS=http://localhost:5173
export COOKIE_SECURE=false MAIL_TRANSPORT=log ENDPOINT_ALLOWED_DOMAINS=example.test ALLOW_QUICK_TUNNEL=true AUTO_MIGRATE=true
echo "=== Host agent config snippet (pin this key) ==="
npx tsx src/scripts/keys.ts show --file .dev/signing-key.pem
echo "=== Control plane: http://${HOST}:${PORT}  (verification/reset mails are printed to this log) ==="
exec npx tsx src/server.ts
