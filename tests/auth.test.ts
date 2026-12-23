import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp, PASSWORD, uniqueEmail, type TestCtx } from './helpers/app.js';
import { Api, randomIp, Session } from './helpers/client.js';

let t: TestCtx; let api: Api;
beforeAll(async () => { t = await createTestApp(); api = new Api(t); });
afterAll(async () => { await t.close(); });
const tokenFrom = (email: string) => /token=([\w-]+)/.exec(t.mailer.last(email)!.text)![1]!;

describe('registration, verification, login', () => {
  it('registers, verifies once, logs in, reads /me, logs out; cookies have the documented attributes', async () => {
    const email = uniqueEmail(); const s = new Session(email);
    const reg = await api.ok('registerUser', { body: { email, password: PASSWORD } }, 201);
    expect(reg.user.email_verified).toBe(false);
    await api.err('login', 403, 'email_not_verified', { body: { email, password: PASSWORD } });
    const tok = tokenFrom(email);
    await api.ok('verifyEmail', { body: { token: tok } }, 204);
    await api.err('verifyEmail', 410, 'token_expired', { body: { token: tok } });
    const raw = await t.app.inject({ method: 'POST', url: '/api/v1/auth/login', payload: { email, password: PASSWORD } });
    expect(raw.statusCode).toBe(200);
    const sc = ([] as string[]).concat(raw.headers['set-cookie'] as string[]);
    const get = (n: string) => sc.find((c) => c.startsWith(`${n}=`))!;
    expect(get('dt_access')).toMatch(/HttpOnly/); expect(get('dt_access')).toMatch(/Path=\/api\/v1/); expect(get('dt_access')).toMatch(/SameSite=Strict/);
    expect(get('dt_refresh')).toMatch(/Path=\/api\/v1\/auth/); expect(get('dt_refresh')).toMatch(/HttpOnly/);
    expect(get('dt_csrf')).not.toMatch(/HttpOnly/);
    const login = await api.ok('login', { body: { email, password: PASSWORD }, s }, 200);
    s.csrf = login.csrf_token; s.userId = login.user.id;
    const me = await api.ok('getMe', { s });
    expect(me.user.id).toBe(s.userId); expect(me.mfa).toEqual({ enabled: false, supported: false });
    await api.ok('logout', { s }, 204);
    await api.err('getMe', 401, 'unauthenticated', { s });
  });

  it('does not leak account existence: duplicate register, login failures, reset and resend', async () => {
    const existing = await api.user();
    const reg = await api.ok('registerUser', { body: { email: existing.email, password: PASSWORD } }, 201);
    expect(reg.user.email_verified).toBe(false); expect(reg.user.id).not.toBe(existing.userId);
    expect(t.mailer.last(existing.email)!.subject).toMatch(/registration attempt/);
    const bad = await api.err('login', 401, 'invalid_credentials', { body: { email: existing.email, password: 'wrong-password-123' } });
    const unk = await api.err('login', 401, 'invalid_credentials', { body: { email: uniqueEmail(), password: 'wrong-password-123' } });
    expect(bad.body.error.message).toBe(unk.body.error.message);
    const before = t.mailer.outbox.length;
    await api.ok('requestPasswordReset', { body: { email: uniqueEmail() } }, 202);
    await api.ok('resendVerification', { body: { email: uniqueEmail() } }, 202);
    expect(t.mailer.outbox.length).toBe(before);
  });

  it('rejects unknown fields and malformed JSON with the error envelope', async () => {
    const r = await api.err('login', 400, 'validation_failed', { body: { email: 'a@b.test', password: 'x', extra: 1 }, skipValidation: true });
    expect(r.body.error.request_id).toBeTruthy();
    await api.err('login', 400, 'bad_request', { rawBody: '{not json' });
    await api.err('registerUser', 400, 'validation_failed', { body: { email: 'not-an-email', password: PASSWORD }, skipValidation: true });
    await api.err('registerUser', 400, 'validation_failed', { body: { email: uniqueEmail(), password: 'short' }, skipValidation: true });
  });
});

describe('sessions, refresh rotation, CSRF, origin', () => {
  it('requires CSRF token and allowed Origin on state-changing cookie requests', async () => {
    const s = await api.user();
    await api.err('createWorkspace', 403, 'csrf_failed', { body: { name: 'x' }, s, noCsrf: true });
    await api.err('createWorkspace', 403, 'csrf_failed', { body: { name: 'x' }, s: Object.assign(new Session(s.email), { cookies: s.cookies, csrf: 'bogus.token' }) });
    await api.err('createWorkspace', 403, 'origin_denied', { body: { name: 'x' }, s, headers: { origin: 'https://evil.example' } });
    await api.ok('createWorkspace', { body: { name: 'x' }, s, headers: { origin: 'http://localhost:5173' } }, 201);
    // a CSRF token minted for a different login session must not work
    const other = await api.user();
    await api.err('createWorkspace', 403, 'csrf_failed', { body: { name: 'x' }, s: Object.assign(new Session(s.email), { cookies: new Map([...s.cookies, ['dt_csrf', other.csrf]]), csrf: other.csrf }) });
  });

  it('expires access tokens after 15 minutes and refresh rotates; reuse of an old refresh token revokes the session', async () => {
    const s = await api.user();
    t.clock.advanceS(16 * 60);
    await api.err('getMe', 401, 'session_expired', { s });
    const oldRefresh = s.cookies.get('dt_refresh')!;
    const r1 = await api.ok('refreshSession', { s }, 200);
    s.csrf = r1.csrf_token;
    expect(s.cookies.get('dt_refresh')).not.toBe(oldRefresh);
    await api.ok('getMe', { s });
    // immediate replay of the old token (within grace): rejected, session survives
    const replay = new Session(s.email); replay.cookies = new Map(s.cookies); replay.cookies.set('dt_refresh', oldRefresh); replay.csrf = s.csrf;
    await api.err('refreshSession', 401, 'unauthenticated', { s: replay });
    await api.ok('getMe', { s });
    // later replay: treated as theft, whole session family revoked, event audited
    t.clock.advanceS(30);
    const replay2 = new Session(s.email); replay2.cookies = new Map(s.cookies); replay2.cookies.set('dt_refresh', oldRefresh); replay2.csrf = s.csrf;
    await api.err('refreshSession', 401, 'session_expired', { s: replay2 });
    await api.err('getMe', 401, 'session_expired', { s });
    const ev = await t.db.query(`SELECT 1 FROM audit_events WHERE event_type='auth.refresh_reuse' AND actor_user_id=$1`, [s.userId]);
    expect(ev.rowCount).toBe(1);
  });

  it('lists login sessions, revokes one, and revokes all others only after reauth', async () => {
    const email = uniqueEmail();
    const a = await api.user(email);
    const b = new Session(email); const lb = await api.ok('login', { body: { email, password: PASSWORD }, s: b }, 200); b.csrf = lb.csrf_token;
    const list = await api.ok('listLoginSessions', { s: a });
    expect(list.items).toHaveLength(2); expect(list.items.filter((x: { current: boolean }) => x.current)).toHaveLength(1);
    await api.err('revokeOtherLoginSessions', 403, 'reauth_required', { s: a });
    await api.reauth(a);
    const r = await api.ok('revokeOtherLoginSessions', { s: a }); expect(r.revoked).toBe(1);
    await api.err('getMe', 401, 'session_expired', { s: b });
    await api.ok('getMe', { s: a });
    const c = new Session(email); const lc = await api.ok('login', { body: { email, password: PASSWORD }, s: c }, 200); c.csrf = lc.csrf_token;
    const cid = (await api.ok('getMe', { s: c })).login_session_id;
    await api.ok('revokeLoginSession', { params: { loginSessionId: cid }, s: a }, 204);
    await api.err('getMe', 401, 'session_expired', { s: c });
    await api.err('revokeLoginSession', 404, 'not_found', { params: { loginSessionId: cid }, s: a });
    const stranger = await api.user();
    await api.err('revokeLoginSession', 404, 'not_found', { params: { loginSessionId: list.items[0].id }, s: stranger });
  });
});

describe('reauth, password change and reset', () => {
  it('reauth freshness lasts 5 minutes and wrong password fails', async () => {
    const s = await api.user();
    await api.err('reauthenticate', 401, 'invalid_credentials', { body: { password: 'nope-nope-nope' }, s });
    expect((await api.ok('getMe', { s })).reauth_expires_at).toBeNull();
    await api.reauth(s);
    expect((await api.ok('getMe', { s })).reauth_expires_at).not.toBeNull();
    t.clock.advanceS(301);
    expect((await api.ok('getMe', { s })).reauth_expires_at).toBeNull();
    await api.err('changePassword', 403, 'reauth_required', { body: { current_password: PASSWORD, new_password: 'another long password 1' }, s });
  });

  it('change password revokes other sessions; reset flow is single-use, revokes all sessions and does not need email re-verify', async () => {
    const email = uniqueEmail();
    const a = await api.user(email);
    const b = new Session(email); const lb = await api.ok('login', { body: { email, password: PASSWORD }, s: b }, 200); b.csrf = lb.csrf_token;
    await api.reauth(a);
    await api.err('changePassword', 401, 'invalid_credentials', { body: { current_password: 'wrong-password-xx', new_password: 'another long password 1' }, s: a });
    await api.ok('changePassword', { body: { current_password: PASSWORD, new_password: 'another long password 1' }, s: a }, 204);
    await api.err('getMe', 401, 'session_expired', { s: b });
    await api.ok('getMe', { s: a });
    await api.err('login', 401, 'invalid_credentials', { body: { email, password: PASSWORD } });

    await api.ok('requestPasswordReset', { body: { email } }, 202);
    const tok = tokenFrom(email);
    await api.ok('confirmPasswordReset', { body: { token: tok, new_password: 'brand new passphrase 77' } }, 204);
    await api.err('confirmPasswordReset', 410, 'token_expired', { body: { token: tok, new_password: 'brand new passphrase 88' } });
    await api.err('getMe', 401, 'session_expired', { s: a });
    const s = new Session(email, 'brand new passphrase 77');
    await api.ok('login', { body: { email, password: s.password }, s }, 200);
  });

  it('reset tokens expire after 1 hour', async () => {
    const email = (await api.user()).email;
    await api.ok('requestPasswordReset', { body: { email } }, 202);
    const tok = tokenFrom(email);
    t.clock.advanceS(3601);
    await api.err('confirmPasswordReset', 410, 'token_expired', { body: { token: tok, new_password: 'brand new passphrase 77' } });
  });
});

describe('abuse controls (real limits)', () => {
  it('locks an account after 10 failures and rate-limits login per IP', async () => {
    const strict = await createTestApp({ RATE_LIMIT_SCALE: '1' });
    try {
      const sapi = new Api(strict);
      const u = await sapi.user(uniqueEmail(), '10.9.9.9');
      strict.clock.t = Math.ceil(Date.now() / 900_000) * 900_000 + 1000; // align fixed windows
      const ip = '10.1.2.3';
      for (let i = 0; i < 10; i++) {
        if (i === 5) strict.clock.advanceS(61);
        await sapi.err('login', 401, 'invalid_credentials', { body: { email: u.email, password: 'wrong-password-123' }, ip });
      }
      strict.clock.advanceS(61);
      const locked = await sapi.err('login', 403, 'account_locked', { body: { email: u.email, password: PASSWORD }, ip });
      expect(Number(locked.headers['retry-after'])).toBeGreaterThan(0);
      // same account from a different IP is not locked (per account+IP)
      const s2 = new Session(u.email); await sapi.ok('login', { body: { email: u.email, password: PASSWORD }, s: s2, ip: '10.4.4.4' }, 200);
      // per-IP login limit: 10/min
      for (let i = 0; i < 10; i++) await sapi.call('login', { body: { email: uniqueEmail(), password: 'wrong-password-123' }, ip: '10.7.7.7', skipResponseCheck: true });
      const lim = await sapi.err('login', 429, 'rate_limited', { body: { email: uniqueEmail(), password: 'wrong-password-123' }, ip: '10.7.7.7' });
      expect(Number(lim.headers['retry-after'])).toBeGreaterThan(0);
      // registration: 5/hour/IP
      for (let i = 0; i < 5; i++) await sapi.ok('registerUser', { body: { email: uniqueEmail(), password: PASSWORD }, ip: '10.8.8.8' }, 201);
      await sapi.err('registerUser', 429, 'rate_limited', { body: { email: uniqueEmail(), password: PASSWORD }, ip: '10.8.8.8' });
    } finally { await strict.close(); }
  });
  it('uses unique IPs helper', () => { expect(randomIp()).toMatch(/^10\./); });
});
