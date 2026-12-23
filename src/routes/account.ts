import type { FastifyInstance, FastifyRequest } from 'fastify';
import { AppError } from '../errors.js';
import type { Ctx, Deps, UserRow } from '../ctx.js';
import { tx, type Queryable } from '../db.js';
import { dummyVerify, hashPassword, newId, randomToken, sha256Hex, verifyPassword } from '../crypto.js';
import {
  ABSOLUTE_TTL_S, ACCESS_TTL_S, REAUTH_TTL_S, REFRESH_TTL_S, checkCsrf, checkOrigin, clearSessionCookies, COOKIE,
  defineRoute, makeCsrf, setSessionCookies,
} from '../http.js';
import {
  ChangePasswordRequest, EmailRequest, LoginRequest, PageQuery, PasswordResetConfirm, ReauthRequest, RegisterRequest,
  TokenRequest, parse,
} from '../schemas.js';
import { audit, decodeCursor, failCount, failReset, iso, pageOf, rateHit, LIVEISH } from '../services.js';
import { auditJson, sessionJson, SESSION_SELECT, userJson } from '../serialize.js';
import type { SessionJoin } from '../serialize.js';

const VERIFY_TTL_S = 24 * 3600;
const RESET_TTL_S = 3600;
const REFRESH_REUSE_GRACE_MS = 10_000;

function ipPrefix(ip: string | undefined): string | null {
  if (!ip) return null;
  const v4 = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(ip);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (ip.includes(':')) return `${ip.split(':').slice(0, 3).join(':')}::/48`;
  return null;
}
const ua = (req: FastifyRequest): string | null => {
  const v = req.headers['user-agent']; return typeof v === 'string' ? v.slice(0, 256) : null;
};
const lockKey = (email: string, ip: string) => `loginfail:${sha256Hex(email)}:${ip}`;

async function issueEmailToken(q: Queryable, userId: string, kind: 'verify_email' | 'password_reset', ttlS: number, now: Date): Promise<string> {
  await q.query(`UPDATE email_tokens SET consumed_at=$3 WHERE user_id=$1 AND kind=$2 AND consumed_at IS NULL`, [userId, kind, now]);
  const token = randomToken(32);
  await q.query(`INSERT INTO email_tokens(id, user_id, kind, token_hash, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
    [newId(), userId, kind, sha256Hex(token), new Date(now.getTime() + ttlS * 1000), now]);
  return token;
}
function sendMail(deps: Deps, to: string, subject: string, text: string): void {
  // Fire-and-forget so response timing does not reveal whether an account exists.
  void deps.mailer.send({ to, subject, text }).catch(() => { /* delivery failures are an operator concern; never block or leak */ });
}

interface Tokens { access: string; refresh: string; csrf: string; accessExpires: Date }
async function createLoginSession(deps: Deps, q: Queryable, user: UserRow, req: FastifyRequest, now: Date): Promise<{ id: string; tokens: Tokens }> {
  const id = newId();
  const access = randomToken(32), refresh = randomToken(32);
  const accessExpires = new Date(now.getTime() + ACCESS_TTL_S * 1000);
  await q.query(
    `INSERT INTO user_sessions(id, user_id, refresh_token_hash, access_token_hash, access_expires_at, expires_at, absolute_expires_at, user_agent, ip_prefix, created_at, last_used_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10)`,
    [id, user.id, sha256Hex(refresh), sha256Hex(access), accessExpires, new Date(now.getTime() + REFRESH_TTL_S * 1000),
      new Date(now.getTime() + ABSOLUTE_TTL_S * 1000), ua(req), ipPrefix(req.ip), now]);
  return { id, tokens: { access, refresh, csrf: makeCsrf(deps, id), accessExpires } };
}
const revokeAll = (q: Queryable, userId: string, now: Date, reason: string, exceptId?: string) =>
  q.query(`UPDATE user_sessions SET revoked_at=$2, revoke_reason=$3 WHERE user_id=$1 AND revoked_at IS NULL AND ($4::uuid IS NULL OR id<>$4)`, [userId, now, reason, exceptId ?? null]);

const USER_COLS = 'id, email, display_name, status, email_verified_at, created_at, password_hash';

export function accountRoutes(app: FastifyInstance, deps: Deps): void {
  const { db } = deps;

  defineRoute(app, deps, { op: 'registerUser', method: 'POST', url: '/api/v1/auth/register', auth: 'none', handler: async (c) => {
    const b = parse(RegisterRequest, c.body);
    await rateHit(deps, db, `register:ip:${c.req.ip}`, 5, 3600);
    const display = b.display_name ?? b.email.split('@')[0]!.slice(0, 80);
    const pwHash = await hashPassword(b.password); // always hash: equalises timing with the duplicate path
    const existing = (await db.query('SELECT id FROM users WHERE email=$1', [b.email])).rows[0];
    c.reply.code(201);
    if (existing) {
      sendMail(deps, b.email, 'DarkTunnel registration attempt',
        'Someone tried to register a DarkTunnel account with this email address. If this was you, use "Forgot password" to regain access. If not, you can ignore this message.');
      await audit(db, c.now, { subject: existing.id, type: 'auth.register', outcome: 'denied', meta: { reason: 'duplicate_email' } });
      return { user: { id: newId(), email: b.email, display_name: display, email_verified: false, status: 'active', created_at: c.now.toISOString() } };
    }
    const id = newId();
    const user = await tx(db, async (q) => {
      await q.query(`INSERT INTO users(id, email, password_hash, display_name, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$5)`, [id, b.email, pwHash, display, c.now]);
      const token = await issueEmailToken(q, id, 'verify_email', VERIFY_TTL_S, c.now);
      await audit(q, c.now, { actor: id, type: 'auth.register' });
      return token;
    });
    sendMail(deps, b.email, 'Verify your DarkTunnel email',
      `Welcome to DarkTunnel.\n\nVerify your email address by opening:\n${deps.cfg.webBaseUrl}/verify-email?token=${user}\n\nThis link expires in 24 hours.`);
    return { user: { id, email: b.email, display_name: display, email_verified: false, status: 'active', created_at: c.now.toISOString() } };
  } });

  defineRoute(app, deps, { op: 'verifyEmail', method: 'POST', url: '/api/v1/auth/verify-email', auth: 'none', handler: async (c) => {
    const b = parse(TokenRequest, c.body);
    await rateHit(deps, db, `verify:ip:${c.req.ip}`, 30, 3600);
    await tx(db, async (q) => {
      const r = await q.query(
        `UPDATE email_tokens SET consumed_at=$2 WHERE token_hash=$1 AND kind='verify_email' AND consumed_at IS NULL AND expires_at > $2 RETURNING user_id`,
        [sha256Hex(b.token), c.now]);
      if (!r.rows[0]) throw new AppError('token_expired', 'Verification link is invalid or has expired');
      const uid = r.rows[0].user_id as string;
      await q.query('UPDATE users SET email_verified_at = COALESCE(email_verified_at, $2), updated_at=$2 WHERE id=$1', [uid, c.now]);
      await audit(q, c.now, { actor: uid, type: 'auth.verify_email' });
    });
    c.reply.code(204);
  } });

  defineRoute(app, deps, { op: 'resendVerification', method: 'POST', url: '/api/v1/auth/resend-verification', auth: 'none', handler: async (c) => {
    const b = parse(EmailRequest, c.body);
    await rateHit(deps, db, `resend:ip:${c.req.ip}`, 5, 3600);
    await rateHit(deps, db, `resend:email:${sha256Hex(b.email)}`, 5, 3600);
    const u = (await db.query('SELECT id FROM users WHERE email=$1 AND email_verified_at IS NULL AND status=\'active\'', [b.email])).rows[0];
    if (u) {
      const token = await issueEmailToken(db, u.id as string, 'verify_email', VERIFY_TTL_S, c.now);
      sendMail(deps, b.email, 'Verify your DarkTunnel email', `Verify your email address by opening:\n${deps.cfg.webBaseUrl}/verify-email?token=${token}\n\nThis link expires in 24 hours.`);
    }
    c.reply.code(202);
  } });

  defineRoute(app, deps, { op: 'login', method: 'POST', url: '/api/v1/auth/login', auth: 'none', handler: async (c) => {
    const b = parse(LoginRequest, c.body);
    const ip = c.req.ip;
    await rateHit(deps, db, `login:ip:${ip}`, 10, 60);
    const lk = lockKey(b.email, ip);
    const f = await failCount(deps, db, lk, 900);
    if (f.count >= 10 * deps.cfg.rateLimitScale) {
      throw new AppError('account_locked', 'Too many failed attempts; try again later', undefined, { 'retry-after': String(f.retry) });
    }
    const u = (await db.query(`SELECT ${USER_COLS} FROM users WHERE email=$1`, [b.email])).rows[0] as (UserRow & { password_hash: string }) | undefined;
    const ok = u ? await verifyPassword(u.password_hash, b.password) : (await dummyVerify(b.password), false);
    if (!u || !ok || u.status !== 'active') {
      await rateHit(deps, db, lk, 1_000_000, 900);
      await audit(db, c.now, { subject: u?.id ?? null, type: 'auth.login_failure', outcome: 'failure', meta: { reason: 'invalid_credentials' } });
      throw new AppError('invalid_credentials', 'Email or password is incorrect');
    }
    if (!u.email_verified_at) {
      await audit(db, c.now, { actor: u.id, type: 'auth.login_failure', outcome: 'denied', meta: { reason: 'email_not_verified' } });
      throw new AppError('email_not_verified', 'Verify your email address before signing in');
    }
    await failReset(db, lk);
    const { id, tokens } = await tx(db, async (q) => {
      const s = await createLoginSession(deps, q, u, c.req, c.now);
      await audit(q, c.now, { actor: u.id, type: 'auth.login_success', meta: { login_session_id: s.id } });
      return s;
    });
    setSessionCookies(deps, c.reply, tokens);
    void id;
    return { user: userJson(u), csrf_token: tokens.csrf, access_expires_at: tokens.accessExpires.toISOString() };
  } });

  defineRoute(app, deps, { op: 'logout', method: 'POST', url: '/api/v1/auth/logout', auth: 'user', handler: async (c) => {
    await tx(db, async (q) => {
      await q.query(`UPDATE user_sessions SET revoked_at=$2, revoke_reason='logout' WHERE id=$1 AND revoked_at IS NULL`, [c.user.session.id, c.now]);
      await audit(q, c.now, { actor: c.user.user.id, type: 'auth.logout' });
    });
    clearSessionCookies(deps, c.reply);
    c.reply.code(204);
  } });

  defineRoute(app, deps, { op: 'refreshSession', method: 'POST', url: '/api/v1/auth/refresh', auth: 'refresh', handler: async (c) => {
    checkOrigin(deps, c.req);
    const rt = c.req.cookies[COOKIE.refresh];
    if (!rt) throw new AppError('unauthenticated', 'No refresh token');
    await rateHit(deps, db, `refresh:ip:${c.req.ip}`, 60, 60);
    const h = sha256Hex(rt);
    type Outcome = { kind: 'reuse' } | { kind: 'grace' } | { kind: 'missing' } | { kind: 'expired' } | { kind: 'ok'; user: UserRow; tokens: Tokens };
    const out = await tx(db, async (q): Promise<Outcome> => {
      const cur = (await q.query('SELECT * FROM user_sessions WHERE refresh_token_hash=$1 FOR UPDATE', [h])).rows[0];
      if (!cur) {
        const prev = (await q.query('SELECT * FROM user_sessions WHERE prev_refresh_token_hash=$1 FOR UPDATE', [h])).rows[0];
        if (!prev) return { kind: 'missing' };
        if (prev.revoked_at) return { kind: 'expired' };
        if (prev.rotated_at && c.now.getTime() - prev.rotated_at.getTime() < REFRESH_REUSE_GRACE_MS) return { kind: 'grace' };
        await q.query(`UPDATE user_sessions SET revoked_at=$2, revoke_reason='refresh_reuse' WHERE id=$1`, [prev.id, c.now]);
        await audit(q, c.now, { actor: prev.user_id, type: 'auth.refresh_reuse', outcome: 'denied', meta: { login_session_id: prev.id } });
        return { kind: 'reuse' };
      }
      if (cur.revoked_at || cur.expires_at <= c.now || cur.absolute_expires_at <= c.now) return { kind: 'expired' };
      checkCsrf(deps, c.req, cur.id);
      const user = (await q.query(`SELECT ${USER_COLS} FROM users WHERE id=$1`, [cur.user_id])).rows[0] as UserRow;
      if (user.status !== 'active') return { kind: 'expired' };
      const access = randomToken(32), refresh = randomToken(32);
      const accessExpires = new Date(c.now.getTime() + ACCESS_TTL_S * 1000);
      const expires = new Date(Math.min(c.now.getTime() + REFRESH_TTL_S * 1000, cur.absolute_expires_at.getTime()));
      await q.query(
        `UPDATE user_sessions SET prev_refresh_token_hash=refresh_token_hash, refresh_token_hash=$2, rotated_at=$3, access_token_hash=$4,
                access_expires_at=$5, expires_at=$6, last_used_at=$3 WHERE id=$1`,
        [cur.id, sha256Hex(refresh), c.now, sha256Hex(access), accessExpires, expires]);
      return { kind: 'ok', user, tokens: { access, refresh, csrf: makeCsrf(deps, cur.id), accessExpires } };
    });
    if (out.kind === 'grace') throw new AppError('unauthenticated', 'Refresh already performed; retry with the latest cookie');
    if (out.kind === 'missing') throw new AppError('session_expired', 'Session expired or revoked');
    if (out.kind !== 'ok') { clearSessionCookies(deps, c.reply); throw new AppError('session_expired', 'Session expired or revoked'); }
    setSessionCookies(deps, c.reply, out.tokens);
    return { user: userJson(out.user), csrf_token: out.tokens.csrf, access_expires_at: out.tokens.accessExpires.toISOString() };
  } });

  defineRoute(app, deps, { op: 'requestPasswordReset', method: 'POST', url: '/api/v1/auth/password-reset/request', auth: 'none', handler: async (c) => {
    const b = parse(EmailRequest, c.body);
    await rateHit(deps, db, `pwreset:${c.req.ip}:${sha256Hex(b.email)}`, 5, 3600);
    await rateHit(deps, db, `pwreset:ip:${c.req.ip}`, 30, 3600);
    const u = (await db.query(`SELECT id FROM users WHERE email=$1 AND status='active'`, [b.email])).rows[0];
    if (u) {
      const token = await issueEmailToken(db, u.id as string, 'password_reset', RESET_TTL_S, c.now);
      await audit(db, c.now, { subject: u.id as string, type: 'auth.password_reset_requested' });
      sendMail(deps, b.email, 'Reset your DarkTunnel password', `Reset your password by opening:\n${deps.cfg.webBaseUrl}/reset-password?token=${token}\n\nThis link expires in 1 hour. If you did not request it, ignore this message.`);
    }
    c.reply.code(202);
  } });

  defineRoute(app, deps, { op: 'confirmPasswordReset', method: 'POST', url: '/api/v1/auth/password-reset/confirm', auth: 'none', handler: async (c) => {
    const b = parse(PasswordResetConfirm, c.body);
    await rateHit(deps, db, `pwresetc:ip:${c.req.ip}`, 20, 3600);
    const pw = await hashPassword(b.new_password);
    await tx(db, async (q) => {
      const r = await q.query(
        `UPDATE email_tokens SET consumed_at=$2 WHERE token_hash=$1 AND kind='password_reset' AND consumed_at IS NULL AND expires_at > $2 RETURNING user_id`,
        [sha256Hex(b.token), c.now]);
      if (!r.rows[0]) throw new AppError('token_expired', 'Reset link is invalid or has expired');
      const uid = r.rows[0].user_id as string;
      await q.query(`UPDATE users SET password_hash=$2, email_verified_at=COALESCE(email_verified_at,$3), updated_at=$3 WHERE id=$1`, [uid, pw, c.now]);
      await q.query(`UPDATE email_tokens SET consumed_at=$2 WHERE user_id=$1 AND kind='password_reset' AND consumed_at IS NULL`, [uid, c.now]);
      await revokeAll(q, uid, c.now, 'password_reset');
      await audit(q, c.now, { actor: uid, type: 'auth.password_changed', meta: { via: 'reset' } });
    });
    c.reply.code(204);
  } });

  defineRoute(app, deps, { op: 'reauthenticate', method: 'POST', url: '/api/v1/auth/reauth', auth: 'user', handler: async (c) => {
    const b = parse(ReauthRequest, c.body);
    await rateHit(deps, db, `reauth:user:${c.user.user.id}`, 10, 60);
    const lk = lockKey(c.user.user.email, c.req.ip);
    const f = await failCount(deps, db, lk, 900);
    if (f.count >= 10 * deps.cfg.rateLimitScale) throw new AppError('account_locked', 'Too many failed attempts; try again later', undefined, { 'retry-after': String(f.retry) });
    const row = (await db.query('SELECT password_hash FROM users WHERE id=$1', [c.user.user.id])).rows[0];
    if (!(await verifyPassword(row.password_hash as string, b.password))) {
      await rateHit(deps, db, lk, 1_000_000, 900);
      await audit(db, c.now, { actor: c.user.user.id, type: 'auth.reauth', outcome: 'failure' });
      throw new AppError('invalid_credentials', 'Password is incorrect');
    }
    await failReset(db, lk);
    await db.query('UPDATE user_sessions SET reauth_at=$2 WHERE id=$1', [c.user.session.id, c.now]);
    await audit(db, c.now, { actor: c.user.user.id, type: 'auth.reauth' });
    return { reauth_expires_at: new Date(c.now.getTime() + REAUTH_TTL_S * 1000).toISOString() };
  } });

  // ---------------- /me ----------------
  defineRoute(app, deps, { op: 'getMe', method: 'GET', url: '/api/v1/me', auth: 'user', handler: async (c) => {
    const ra = c.user.session.reauth_at;
    const exp = ra ? new Date(ra.getTime() + REAUTH_TTL_S * 1000) : null;
    return {
      user: userJson(c.user.user), mfa: { enabled: false, supported: false },
      login_session_id: c.user.session.id, reauth_expires_at: exp && exp > c.now ? exp.toISOString() : null,
    };
  } });

  defineRoute(app, deps, { op: 'changePassword', method: 'POST', url: '/api/v1/me/password', auth: 'user', fresh: true, handler: async (c) => {
    const b = parse(ChangePasswordRequest, c.body);
    const row = (await db.query('SELECT password_hash FROM users WHERE id=$1', [c.user.user.id])).rows[0];
    if (!(await verifyPassword(row.password_hash as string, b.current_password))) throw new AppError('invalid_credentials', 'Current password is incorrect');
    const pw = await hashPassword(b.new_password);
    await tx(db, async (q) => {
      await q.query('UPDATE users SET password_hash=$2, updated_at=$3 WHERE id=$1', [c.user.user.id, pw, c.now]);
      await revokeAll(q, c.user.user.id, c.now, 'password_changed', c.user.session.id);
      await audit(q, c.now, { actor: c.user.user.id, type: 'auth.password_changed', meta: { via: 'change' } });
    });
    c.reply.code(204);
  } });

  defineRoute(app, deps, { op: 'listLoginSessions', method: 'GET', url: '/api/v1/me/sessions', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    const r = await db.query(
      `SELECT * FROM user_sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at > $2 AND absolute_expires_at > $2
         AND ($3::timestamptz IS NULL OR (created_at, id) < ($3, $4::uuid)) ORDER BY created_at DESC, id DESC LIMIT $5`,
      [c.user.user.id, c.now, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as { created_at: Date; id: string }[], q.limit);
    return {
      items: (p.items as unknown as { id: string; created_at: Date; last_used_at: Date; expires_at: Date; user_agent: string | null; ip_prefix: string | null }[]).map((s) => ({
        id: s.id, created_at: s.created_at.toISOString(), last_used_at: s.last_used_at.toISOString(), expires_at: s.expires_at.toISOString(),
        current: s.id === c.user.session.id, user_agent: s.user_agent, ip_prefix: s.ip_prefix,
      })), next_cursor: p.next_cursor,
    };
  } });

  defineRoute(app, deps, { op: 'revokeOtherLoginSessions', method: 'POST', url: '/api/v1/me/sessions/revoke-others', auth: 'user', fresh: true, handler: async (c) => {
    const n = await tx(db, async (q) => {
      const r = await revokeAll(q, c.user.user.id, c.now, 'revoked_others', c.user.session.id);
      await audit(q, c.now, { actor: c.user.user.id, type: 'auth.sessions_revoked', meta: { count: r.rowCount ?? 0 } });
      return r.rowCount ?? 0;
    });
    return { revoked: n };
  } });

  defineRoute(app, deps, { op: 'revokeLoginSession', method: 'DELETE', url: '/api/v1/me/sessions/:loginSessionId', auth: 'user', handler: async (c) => {
    const r = await db.query(
      `UPDATE user_sessions SET revoked_at=$3, revoke_reason='user_revoked' WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL RETURNING id`,
      [c.params.loginSessionId, c.user.user.id, c.now]);
    if (!r.rows[0]) throw new AppError('not_found', 'Login session not found');
    await audit(db, c.now, { actor: c.user.user.id, type: 'auth.sessions_revoked', meta: { count: 1 } });
    if (c.params.loginSessionId === c.user.session.id) clearSessionCookies(deps, c.reply);
    c.reply.code(204);
  } });

  defineRoute(app, deps, { op: 'listMyInvitations', method: 'GET', url: '/api/v1/me/invitations', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    const r = await db.query(
      `SELECT s.id, s.role, s.expires_at, s.created_at, d.id AS device_id, d.name AS device_name, d.platform, ou.id AS by_id, ou.display_name AS by_name
         FROM device_shares s JOIN devices d ON d.id=s.device_id JOIN users ou ON ou.id=s.created_by_user_id
        WHERE s.invited_user_id=$1 AND s.status='pending' AND (s.expires_at IS NULL OR s.expires_at > $2) AND d.status <> 'revoked'
          AND ($3::timestamptz IS NULL OR (s.created_at, s.id) < ($3, $4::uuid)) ORDER BY s.created_at DESC, s.id DESC LIMIT $5`,
      [c.user.user.id, c.now, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as { created_at: Date; id: string }[], q.limit);
    return {
      items: (p.items as unknown as Record<string, unknown>[]).map((s) => ({
        share_id: s.id, device: { id: s.device_id, name: s.device_name, platform: s.platform }, role: s.role,
        invited_by: { id: s.by_id, display_name: s.by_name }, expires_at: iso(s.expires_at as Date | null), created_at: (s.created_at as Date).toISOString(),
      })), next_cursor: p.next_cursor,
    };
  } });

  const sessionList = async (c: Ctx, scope: 'live' | 'all') => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    const r = await db.query(
      `SELECT ${SESSION_SELECT} FROM terminal_sessions s JOIN devices d ON d.id=s.device_id JOIN users u ON u.id=s.initiating_user_id
        WHERE s.initiating_user_id=$1 AND d.status <> 'revoked'
          AND (d.owner_user_id=$1 OR EXISTS (SELECT 1 FROM device_shares sh WHERE sh.device_id=d.id AND sh.invited_user_id=$1 AND sh.status='active' AND (sh.expires_at IS NULL OR sh.expires_at > $2)))
          AND ($3::text = 'all' OR s.status = ANY($4))
          AND ($5::timestamptz IS NULL OR (s.created_at, s.id) < ($5, $6::uuid)) ORDER BY s.created_at DESC, s.id DESC LIMIT $7`,
      [c.user.user.id, c.now, scope, [...LIVEISH], cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as SessionJoin[], q.limit);
    return { items: p.items.map(sessionJson), next_cursor: p.next_cursor };
  };
  defineRoute(app, deps, { op: 'listMyTerminalSessions', method: 'GET', url: '/api/v1/me/terminal-sessions', auth: 'user', handler: async (c) => {
    const scope = c.query.scope === 'all' ? 'all' : c.query.scope === undefined || c.query.scope === 'live' ? 'live' : null;
    if (!scope) throw new AppError('validation_failed', 'Invalid scope', { fields: { scope: 'must be live or all' } });
    return sessionList(c, scope);
  } });

  defineRoute(app, deps, { op: 'listMyAuditEvents', method: 'GET', url: '/api/v1/me/audit-events', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    const r = await db.query(
      `SELECT * FROM audit_events WHERE (actor_user_id=$1 OR subject_user_id=$1) AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3::uuid))
        ORDER BY created_at DESC, id DESC LIMIT $4`, [c.user.user.id, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as { created_at: Date; id: string }[], q.limit);
    return { items: (p.items as unknown as Parameters<typeof auditJson>[0][]).map(auditJson), next_cursor: p.next_cursor };
  } });
}
