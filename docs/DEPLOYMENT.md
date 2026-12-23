# Deployment (VPS / cloud)

Topology: `Internet → TLS reverse proxy (443) → control plane (127.0.0.1:3000) → PostgreSQL (private network only)`.
Browser terminal traffic does **not** pass through this service (it goes to the host's tunnel endpoint).

1. **Host**: a small VPS, Docker + Compose, a DNS name (e.g. `cp.example.com`), SMTP credentials for verification/reset mail.
2. **Secrets**: `cp .env.example .env` and fill every placeholder; `openssl rand -hex 32` for `PAIRING_PEPPER`/`CSRF_SECRET` (different values); `printf '%s' "$(openssl rand -hex 24)" > secrets/db_password` and put the same password into `DATABASE_URL`; `npm run keys:generate -- --out secrets/signing-key.pem` (copy the printed snippet to host configs); `chmod 600 secrets/*`.
3. **Run**: `docker compose run --rm migrate && docker compose up -d app`. PostgreSQL has no published port; the app is bound to `127.0.0.1:3000`. Set `TRUST_PROXY=1` behind one proxy so rate limiting sees client IPs and **make sure the proxy overwrites, not appends, `X-Forwarded-For`**.
4. **TLS reverse proxy** (examples):
```
# Caddy
cp.example.com {
  encode zstd gzip
  reverse_proxy 127.0.0.1:3000
}
# nginx (certbot-managed certs)
server { listen 443 ssl http2; server_name cp.example.com;
  location / { proxy_pass http://127.0.0.1:3000; proxy_set_header Host $host;
               proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Forwarded-Proto https;
               client_max_body_size 256k; } }
```
The proxy **must not rewrite the request path or body**: host requests are signed over `METHOD`, the exact path+query and the raw body hash. If the web client is served from another origin, list it in `CORS_ALLOWED_ORIGINS` (https only) and use `COOKIE_SAMESITE=strict` only when API and app are same-site (e.g. `app.example.com` + `cp.example.com`, set `COOKIE_DOMAIN`), else same-origin path routing (`/api/v1` on the app host) is simplest.
5. **Firewall**: inbound 443 (and 80 for ACME) only; SSH from admin IPs. Postgres 5432 closed to the internet. **Outbound**: SMTP, DNS, your CA/ACME, container registry. The control plane makes no outbound calls to hosts or tunnels.
6. **Operations**: `GET /healthz` (liveness) and `GET /readyz` (DB + signing key) disclose nothing; JSON logs on stdout with redaction; set up alerts on 5xx and readiness. Run `scripts/backup.sh` daily + `restore-test.sh` regularly (docs/BACKUP_RESTORE.md). Migration order: backup → migrate → start new version (docs/UPGRADE_ROLLBACK_UNINSTALL.md).
7. **Several instances**: supported (rate limits, nonces, quotas and the sweeper use Postgres with advisory locks). Keep the same signing key and secrets on all instances.
Status: the Dockerfile/compose files were written but **not built or run** in the authoring sandbox (no Docker daemon); the application itself was run and tested directly on Node 22 + PostgreSQL 16.
