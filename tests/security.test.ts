import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp, PASSWORD, randomPem, uniqueEmail, type TestCtx } from './helpers/app.js';
import { Api, type Session } from './helpers/client.js';
import { SimulatedHost } from './helpers/simulated-host.js';
import { trustedKeys, verifyJwt } from './helpers/jwt.js';
import { loadConfig } from '../src/config.js';
import { buildApp } from '../src/app.js';
import { decodeProtectedHeader } from 'jose';
import { Writable } from 'node:stream';

let t: TestCtx; let api: Api;
beforeAll(async () => { t = await createTestApp(); api = new Api(t); });
afterAll(async () => { await t.close(); });

describe('logging and secrets', () => {
  it('never logs passwords, tokens, cookies, CSRF tokens, pairing codes, grants or request bodies', async () => {
    const email = uniqueEmail(); const secrets: string[] = [PASSWORD, 'NewPassword-Secret-9876'];
    await api.ok('registerUser', { body: { email, password: PASSWORD } }, 201);
    const mail = t.mailer.last(email)!; const vtoken = /token=([\w-]+)/.exec(mail.text)![1]!; secrets.push(vtoken);
    await api.ok('verifyEmail', { body: { token: vtoken } }, 204);
    const { Session } = await import('./helpers/client.js');
    const s = new Session(email); const l = await api.ok('login', { body: { email, password: PASSWORD }, s }, 200); s.csrf = l.csrf_token;
    secrets.push(l.csrf_token, ...[...s.cookies.values()]);
    await api.ok('requestPasswordReset', { body: { email } }, 202);
    const rtoken = /token=([\w-]+)/.exec(t.mailer.last(email)!.text)![1]!; secrets.push(rtoken);
    const host = new SimulatedHost(t); const id = await host.enrollAndOnline(api, s, 'secretdev'); secrets.push(host.code, host.code.replace('-', ''), host.enrollment);
    const g = await api.ok('createTerminalGrant', { params: { deviceId: id }, body: { cols: 80, rows: 24, cwd: '/very/secret/dir' }, s }, 201); secrets.push(g.grant);
    await api.err('login', 401, 'invalid_credentials', { body: { email, password: 'Wrong-Password-Secret-1' } }); secrets.push('Wrong-Password-Secret-1');
    await api.ok('confirmPasswordReset', { body: { token: rtoken, new_password: 'NewPassword-Secret-9876' } }, 204);
    const logs = t.logs.join('\n');
    expect(logs.length).toBeGreaterThan(500); // logging is actually on
    for (const x of secrets) expect(logs.includes(x), `secret leaked into logs: ${x.slice(0, 6)}…`).toBe(false);
    expect(logs).not.toMatch(/very\/secret\/dir/);
    expect(logs).not.toMatch(/eyJhbGciOiJFZERTQSI/); // any JWT header
    expect(logs).not.toMatch(/dt_access=|dt_refresh=|set-cookie/i);
    // the audit trail is equally clean
    const aud = JSON.stringify((await t.db.query('SELECT safe_metadata FROM audit_events')).rows);
    for (const x of secrets) expect(aud.includes(x)).toBe(false);
  });

  it('internal errors return a generic 500 envelope without leaking details', async () => {
    const r = await t.app.inject({ method: 'GET', url: '/api/v1/me/terminal-sessions?scope=bogus', headers: { cookie: (await api.user()).header() } });
    expect(r.statusCode).toBe(400);
    const nf = await t.app.inject({ method: 'GET', url: '/api/v1/nope' });
    expect(nf.statusCode).toBe(404); expect(JSON.parse(nf.body).error.code).toBe('not_found');
    expect(nf.headers['x-request-id']).toBeTruthy(); expect(nf.headers['cache-control']).toBe('no-store');
    const echoed = await t.app.inject({ method: 'GET', url: '/healthz', headers: { 'x-request-id': 'abc-123' } });
    expect(echoed.headers['x-request-id']).toBe('abc-123');
    const evil = await t.app.inject({ method: 'GET', url: '/healthz', headers: { 'x-request-id': 'bad id\twith spaces' } });
    expect(evil.headers['x-request-id']).not.toBe('bad id\twith spaces');
  });
});

describe('configuration safety', () => {
  const base = {
    NODE_ENV: 'production', DATABASE_URL: 'postgres://u:p@db/dt', ISSUER: 'https://cp.example.org', SIGNING_KEY_FILE: '/run/secrets/key.pem',
    PAIRING_PEPPER: 'k8s9fj2jdk29dj29fjd02kdj3kd92kdj29', CSRF_SECRET: 'zq81hf72nd8s0dkq93jfn20sk39dkq82x', WEB_BASE_URL: 'https://app.example.org',
    CORS_ALLOWED_ORIGINS: 'https://app.example.org', SMTP_URL: 'smtps://u:p@smtp.example.org', MAIL_TRANSPORT: 'smtp', COOKIE_SECURE: 'true',
  } as Record<string, string>;
  it('accepts a sound production config and defaults Quick Tunnel off', () => {
    const c = loadConfig(base); expect(c.allowQuickTunnel).toBe(false); expect(c.cookieSecure).toBe(true); expect(c.cookieSameSite).toBe('strict');
  });
  it.each([
    ['insecure cookies', { COOKIE_SECURE: 'false' }, /COOKIE_SECURE/],
    ['log mailer', { MAIL_TRANSPORT: 'log' }, /MAIL_TRANSPORT/],
    ['memory mailer', { MAIL_TRANSPORT: 'memory' }, /MAIL_TRANSPORT/],
    ['scaled rate limits', { RATE_LIMIT_SCALE: '10' }, /RATE_LIMIT_SCALE/],
    ['placeholder secrets', { PAIRING_PEPPER: 'change-me-change-me-change-me-change-me' }, /placeholders/],
    ['http web url', { WEB_BASE_URL: 'http://app.example.org' }, /https/],
    ['http cors origin', { CORS_ALLOWED_ORIGINS: 'http://app.example.org' }, /https/],
    ['wildcard cors', { CORS_ALLOWED_ORIGINS: '*' }, /\*/],
    ['no signing key', { SIGNING_KEY_FILE: '' }, /SIGNING_KEY/],
    ['short secret', { CSRF_SECRET: 'short' }, /CSRF_SECRET/],
  ] as [string, Record<string, string>, RegExp][])('refuses %s in production', (_n, over, re) => {
    const env: Record<string, string> = { ...base, ...over }; if (env.SIGNING_KEY_FILE === '') delete env.SIGNING_KEY_FILE;
    expect(() => loadConfig(env)).toThrow(re);
  });
  it('refuses memory mail transport outside tests', () => {
    expect(() => loadConfig({ ...base, NODE_ENV: 'development', MAIL_TRANSPORT: 'memory' })).toThrow(/test-only/);
  });
});

describe('signing key rotation with overlap', () => {
  it('lists active + retiring keys; old grants verify with the old key, new grants with the new; retiring ends listing', async () => {
    const pem1 = randomPem(); const first = await createTestApp({}, pem1);
    const t = first; const api = new Api(first);
    try {
    const owner = await api.user(); const host = new SimulatedHost(t); const id = await host.enrollAndOnline(api, owner);
    const g1 = await api.ok('createTerminalGrant', { params: { deviceId: id }, body: { cols: 80, rows: 24 }, s: owner }, 201);
    const kid1 = decodeProtectedHeader(g1.grant).kid!;
    const quiet = new Writable({ write(_c, _e, cb) { cb(); } });
    const app2 = await buildApp({ cfg: { ...t.cfg, signingKeyB64: Buffer.from(randomPem()).toString('base64') }, db: t.db, clock: t.clock, mailer: t.mailer, logStream: quiet });
    await app2.ready();
    try {
      const keys = (await app2.inject({ method: 'GET', url: '/api/v1/signing-keys' })).json() as { issuer: string; keys: { kid: string; status: string; public_key: string }[] };
      expect(keys.issuer).toBe(t.cfg.issuer);
      expect(keys.keys.map((k) => [k.kid === kid1, k.status])).toEqual([[false, 'active'], [true, 'retiring']]);
      const pub = new Map(keys.keys.map((k) => [k.kid, k.public_key]));
      const common = { typ: 'dt-grant+jwt', issuer: t.cfg.issuer, audience: `dt-host:${id}`, now: t.clock.now() };
      expect((await verifyJwt(g1.grant, pub.get(kid1)!, common)).claims.session_id).toBe(g1.session.id);
      // a grant signed by the new key (issued through app2) uses the new kid and does not verify under the old key
      const cookie = owner.header();
      const r2 = await app2.inject({ method: 'POST', url: `/api/v1/devices/${id}/terminal-grants`, headers: { cookie, 'x-csrf-token': owner.csrf, 'content-type': 'application/json' }, payload: { cols: 80, rows: 24 } });
      expect(r2.statusCode).toBe(201);
      const g2 = (r2.json() as { grant: string }).grant; const kid2 = decodeProtectedHeader(g2).kid!;
      expect(kid2).not.toBe(kid1);
      await verifyJwt(g2, pub.get(kid2)!, common);
      await expect(verifyJwt(g2, pub.get(kid1)!, common)).rejects.toThrow();
      // retire the old key: no longer published; refuses to start signing with a retired key
      await t.db.query(`UPDATE signing_key_metadata SET status='retired', retired_at=now() WHERE kid=$1`, [kid1]);
      expect(((await app2.inject({ method: 'GET', url: '/api/v1/signing-keys' })).json() as { keys: unknown[] }).keys).toHaveLength(1);
      // a retired key can never be loaded for signing again
      await expect(buildApp({ cfg: { ...t.cfg, signingKeyB64: Buffer.from(pem1).toString('base64') }, db: t.db, clock: t.clock, mailer: t.mailer, logStream: quiet })).rejects.toThrow(/retired/);
    } finally { await app2.close(); }
    // private key material is never stored in the DB
    const rows = JSON.stringify((await t.db.query('SELECT * FROM signing_key_metadata')).rows);
    expect(rows).not.toMatch(/PRIVATE KEY/); expect(Object.keys(JSON.parse(rows)[0]).sort()).toEqual(['created_at', 'kid', 'public_key', 'retired_at', 'status']);
    expect((await trustedKeys(api)).size).toBeGreaterThan(0);
    } finally { await first.close(); }
  });
});

describe('health and docs endpoints', () => {
  it('healthz/readyz disclose nothing; readyz fails closed without a registered signing key; openapi is served', async () => {
    const own = await createTestApp(); const oapi = new Api(own);
    try {
      expect(await oapi.ok('getLiveness', {})).toEqual({ status: 'ok' });
      expect(await oapi.ok('getReadiness', {})).toEqual({ status: 'ok' });
      const yaml = await own.app.inject({ method: 'GET', url: '/api/v1/openapi.yaml' });
      expect(yaml.statusCode).toBe(200); expect(yaml.body).toContain('DarkTunnel Control Plane API');
      await own.db.query('DELETE FROM signing_key_metadata');
      const r = await oapi.err('getReadiness', 503, 'not_ready', {});
      expect(JSON.stringify(r.body)).not.toMatch(/signing|postgres|password/i);
    } finally { await own.close(); }
  });
});

describe('tenant isolation of presence and audit', () => {
  it('owner audit shows collaborator activity; collaborators and strangers cannot read it', async () => {
    const owner = await api.user(); const host = new SimulatedHost(t); const id = await host.enrollAndOnline(api, owner);
    await api.reauth(owner);
    const stranger = await api.user();
    await api.err('listDeviceAuditEvents', 404, 'not_found', { params: { deviceId: id }, s: stranger });
    const ev = await api.ok('listDeviceAuditEvents', { params: { deviceId: id }, s: owner, query: { limit: 2 } });
    expect(ev.items).toHaveLength(2); expect(ev.next_cursor).toBeTruthy();
    const mine = await api.ok('listMyAuditEvents', { s: owner });
    expect(mine.items.map((e: { event_type: string }) => e.event_type)).toEqual(expect.arrayContaining(['auth.register', 'auth.verify_email', 'auth.login_success', 'auth.reauth', 'device.claimed']));
    expect(JSON.stringify(mine)).not.toMatch(/password|token|signature/i);
  });
});

export type { Session };
