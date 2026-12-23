import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { AppError } from './errors.js';
import type { Ctx, Deps, DeviceRow, HostCtx, UserCtx, UserRow } from './ctx.js';
import {
  b64u, canonicalRequest, ed25519Verify, fingerprintNoSpaces, fromB64u, hmacHex, parsePublicKeyB64u, publicKeyFromRaw,
  randomToken, safeEqual, sha256Hex,
} from './crypto.js';
import { rateHit } from './services.js';
import { uuid } from './schemas.js';

export const ACCESS_TTL_S = 15 * 60;
export const REFRESH_TTL_S = 14 * 24 * 3600;
export const ABSOLUTE_TTL_S = 30 * 24 * 3600;
export const REAUTH_TTL_S = 5 * 60;
export const HOST_SKEW_S = 60;
export const NONCE_TTL_S = 300;

export type AuthMode = 'none' | 'user' | 'refresh' | 'host' | 'hostkey';
export interface RouteSpec {
  op: string; method: 'GET' | 'POST' | 'PATCH' | 'DELETE'; url: string; auth: AuthMode;
  fresh?: boolean; bodyLimit?: number;
  handler: (c: Ctx) => Promise<unknown>;
}
export interface RouteRecord { op: string; method: string; url: string }
export const routeRegistry = new WeakMap<FastifyInstance, RouteRecord[]>();

const UNSAFE = new Set(['POST', 'PATCH', 'PUT', 'DELETE']);

// ---------- cookies / csrf ----------
export const COOKIE = { access: 'dt_access', refresh: 'dt_refresh', csrf: 'dt_csrf' } as const;

export function makeCsrf(deps: Deps, sessionId: string): string {
  const rnd = randomToken(16);
  return `${rnd}.${hmacHex(deps.cfg.csrfSecret, `${sessionId}.${rnd}`).slice(0, 43)}`;
}
export function csrfValid(deps: Deps, sessionId: string, token: string): boolean {
  const [rnd, mac, extra] = token.split('.');
  if (!rnd || !mac || extra !== undefined) return false;
  return safeEqual(mac, hmacHex(deps.cfg.csrfSecret, `${sessionId}.${rnd}`).slice(0, 43));
}
export function checkCsrf(deps: Deps, req: FastifyRequest, sessionId: string): void {
  const header = req.headers['x-csrf-token'];
  const cookie = req.cookies[COOKIE.csrf];
  if (typeof header !== 'string' || !cookie || !safeEqual(header, cookie) || !csrfValid(deps, sessionId, header)) {
    throw new AppError('csrf_failed', 'CSRF token missing or invalid');
  }
}
export function checkOrigin(deps: Deps, req: FastifyRequest): void {
  const origin = req.headers.origin;
  if (origin === undefined) return;
  if (!deps.cfg.corsAllowedOrigins.includes(origin)) throw new AppError('origin_denied', 'Origin not allowed');
}
interface CookieBase { path: string; httpOnly: boolean; maxAge?: number }
function cookieOpts(deps: Deps, o: CookieBase) {
  return { ...o, secure: deps.cfg.cookieSecure, sameSite: deps.cfg.cookieSameSite, ...(deps.cfg.cookieDomain ? { domain: deps.cfg.cookieDomain } : {}) };
}
export function setSessionCookies(deps: Deps, reply: FastifyReply, tokens: { access: string; refresh: string; csrf: string }): void {
  reply.setCookie(COOKIE.access, tokens.access, cookieOpts(deps, { path: '/api/v1', httpOnly: true, maxAge: ACCESS_TTL_S }));
  reply.setCookie(COOKIE.refresh, tokens.refresh, cookieOpts(deps, { path: '/api/v1/auth', httpOnly: true, maxAge: REFRESH_TTL_S }));
  reply.setCookie(COOKIE.csrf, tokens.csrf, cookieOpts(deps, { path: '/', httpOnly: false, maxAge: REFRESH_TTL_S }));
}
export function clearSessionCookies(deps: Deps, reply: FastifyReply): void {
  reply.clearCookie(COOKIE.access, cookieOpts(deps, { path: '/api/v1', httpOnly: true }));
  reply.clearCookie(COOKIE.refresh, cookieOpts(deps, { path: '/api/v1/auth', httpOnly: true }));
  reply.clearCookie(COOKIE.csrf, cookieOpts(deps, { path: '/', httpOnly: false }));
}

// ---------- user auth ----------
export async function authUser(deps: Deps, req: FastifyRequest, now: Date): Promise<UserCtx> {
  const tok = req.cookies[COOKIE.access];
  if (!tok) throw new AppError('unauthenticated', 'Authentication required');
  const r = await deps.db.query(
    `SELECT s.id AS sid, s.user_id, s.reauth_at, s.expires_at, s.absolute_expires_at, s.access_expires_at, s.revoked_at, s.last_used_at,
            u.id, u.email, u.display_name, u.status, u.email_verified_at, u.created_at
       FROM user_sessions s JOIN users u ON u.id = s.user_id WHERE s.access_token_hash = $1`, [sha256Hex(tok)]);
  const row = r.rows[0];
  if (!row || row.revoked_at || row.access_expires_at <= now || row.expires_at <= now || row.absolute_expires_at <= now || row.status !== 'active') {
    throw new AppError('session_expired', 'Session expired or revoked');
  }
  if (now.getTime() - (row.last_used_at as Date).getTime() > 60_000) {
    await deps.db.query('UPDATE user_sessions SET last_used_at=$2 WHERE id=$1', [row.sid, now]);
  }
  const user: UserRow = { id: row.id, email: row.email, display_name: row.display_name, status: row.status, email_verified_at: row.email_verified_at, created_at: row.created_at };
  return { user, session: { id: row.sid, user_id: row.user_id, reauth_at: row.reauth_at, expires_at: row.expires_at, absolute_expires_at: row.absolute_expires_at } };
}
export function requireFresh(uc: UserCtx, now: Date): void {
  if (!uc.session.reauth_at || now.getTime() - uc.session.reauth_at.getTime() > REAUTH_TTL_S * 1000) {
    throw new AppError('reauth_required', 'Re-enter your password to continue');
  }
}

// ---------- host (device-signed) auth ----------
export async function authHost(deps: Deps, req: FastifyRequest, mode: 'device' | 'key', now: Date): Promise<HostCtx> {
  const h = req.headers;
  const one = (n: string): string | undefined => (typeof h[n] === 'string' ? (h[n] as string) : undefined);
  const ts = one('x-dt-timestamp'), nonce = one('x-dt-nonce'), sigS = one('x-dt-signature');
  if (!ts || !nonce || !sigS) throw new AppError('unauthenticated', 'Missing signed-request headers');
  if (!/^\d{1,12}$/.test(ts)) throw new AppError('signature_invalid', 'Bad timestamp');
  const nonceRaw = fromB64u(nonce);
  if (!nonceRaw || nonceRaw.length < 16 || nonceRaw.length > 32) throw new AppError('signature_invalid', 'Bad nonce');
  const sig = fromB64u(sigS);
  if (!sig) throw new AppError('signature_invalid', 'Bad signature encoding');
  if (Math.abs(Math.floor(now.getTime() / 1000) - Number(ts)) > HOST_SKEW_S) throw new AppError('timestamp_skew', 'Clock skew too large');

  let ctx: HostCtx;
  let pub;
  if (mode === 'device') {
    const id = one('x-dt-device');
    if (!id || !uuid.safeParse(id).success) throw new AppError('device_unknown', 'Unknown device');
    const r = await deps.db.query('SELECT * FROM devices WHERE id=$1', [id]);
    const device = r.rows[0] as DeviceRow | undefined;
    if (!device || device.status === 'pending') throw new AppError('device_unknown', 'Unknown device');
    const p = parsePublicKeyB64u(device.public_key);
    if (!p) throw new AppError('internal_error', 'Stored key invalid');
    pub = p.key;
    ctx = { mode, deviceId: id, device, keyRaw: p.raw, keyB64u: device.public_key, rateKey: `host:${id}` };
  } else {
    const k = one('x-dt-key');
    const p = k ? parsePublicKeyB64u(k) : null;
    if (!k || !p) throw new AppError('signature_invalid', 'Bad device key');
    pub = publicKeyFromRaw(p.raw);
    ctx = { mode, keyRaw: p.raw, keyB64u: k, rateKey: `hostkey:${fingerprintNoSpaces(p.raw)}` };
  }
  const canon = canonicalRequest(req.method, req.raw.url ?? req.url, ts, nonce, req.rawBody ?? Buffer.alloc(0));
  if (!ed25519Verify(pub, canon, sig)) throw new AppError('signature_invalid', 'Signature verification failed');
  if (ctx.device?.status === 'revoked') throw new AppError('device_revoked', 'Device has been revoked');
  const scope = ctx.deviceId ?? ctx.rateKey;
  const ins = await deps.db.query(
    'INSERT INTO device_request_nonces(scope, nonce, expires_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING',
    [scope, nonce, new Date(now.getTime() + NONCE_TTL_S * 1000)]);
  if (ins.rowCount === 0) throw new AppError('replayed_request', 'Nonce already used');
  await rateHit(deps, deps.db, ctx.rateKey, 600, 60);
  return ctx;
}

// ---------- route definition ----------
export function defineRoute(app: FastifyInstance, deps: Deps, spec: RouteSpec): void {
  const list = routeRegistry.get(app) ?? [];
  list.push({ op: spec.op, method: spec.method, url: spec.url });
  routeRegistry.set(app, list);
  app.route({
    method: spec.method, url: spec.url, bodyLimit: spec.bodyLimit,
    handler: async (req, reply) => {
      const now = deps.clock.now();
      const params = (req.params ?? {}) as Record<string, string>;
      for (const [k, v] of Object.entries(params)) {
        if (k.endsWith('Id') && !uuid.safeParse(v).success) throw new AppError('not_found', 'Resource not found');
      }
      const ctx = { req, reply, deps, now, body: req.body, params, query: (req.query ?? {}) as Record<string, unknown> } as Ctx;
      if (spec.auth === 'user') {
        if (UNSAFE.has(req.method)) checkOrigin(deps, req);
        ctx.user = await authUser(deps, req, now);
        if (UNSAFE.has(req.method)) checkCsrf(deps, req, ctx.user.session.id);
        if (spec.fresh) requireFresh(ctx.user, now);
      } else if (spec.auth === 'host' || spec.auth === 'hostkey') {
        ctx.host = await authHost(deps, req, spec.auth === 'host' ? 'device' : 'key', now);
      } else if (UNSAFE.has(req.method)) {
        checkOrigin(deps, req);
      }
      const result = await spec.handler(ctx);
      if (result === undefined) return reply.send();
      return reply.send(result);
    },
  });
}
export { b64u };
