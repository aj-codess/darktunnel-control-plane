import type { FastifyInstance } from 'fastify';
import { AppError } from '../errors.js';
import type { Ctx, Deps } from '../ctx.js';
import { advisoryLock, tx, type Queryable } from '../db.js';
import { b64u, newId, randomToken, signJwt } from '../crypto.js';
import { defineRoute } from '../http.js';
import { PageQuery, TerminalGrantRequest, parse } from '../schemas.js';
import { audit, decodeCursor, emitEvent, getAccess, LIVE, pageOf, policyOf, rateHit, type AccessRow } from '../services.js';
import { effectiveStatus, endpointJson, SESSION_SELECT, sessionJson, type SessionJoin } from '../serialize.js';

const TERMINAL_STATUSES = ['starting', 'active', 'detached', 'terminating', 'terminated', 'failed', 'lost'] as const;

async function sessionById(q: Queryable, id: string): Promise<SessionJoin> {
  const r = await q.query(`SELECT ${SESSION_SELECT} FROM terminal_sessions s JOIN devices d ON d.id=s.device_id JOIN users u ON u.id=s.initiating_user_id WHERE s.id=$1`, [id]);
  return r.rows[0] as SessionJoin;
}

/** Create the grant record and signed JWT. Claim order mirrors contract vectors. */
async function issueGrant(deps: Deps, q: Queryable, now: Date, p: {
  deviceId: string; userId: string; sessionId: string; kind: 'initial' | 'reconnect'; role: 'owner' | 'operator';
  cols: number; rows: number; cwd?: string | null; pv: number;
}): Promise<{ jwt: string; expires: Date }> {
  const iat = Math.floor(now.getTime() / 1000);
  const exp = iat + deps.cfg.grantTtlS;
  const jti = randomToken(16);
  await q.query(`INSERT INTO terminal_grants(jti, session_id, device_id, user_id, kind, issued_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [jti, p.sessionId, p.deviceId, p.userId, p.kind, now, new Date(exp * 1000)]);
  const claims: Record<string, unknown> = {
    iss: deps.cfg.issuer, aud: `dt-host:${p.deviceId}`, sub: p.userId, jti, iat, nbf: iat, exp,
    device_id: p.deviceId, user_id: p.userId, session_id: p.sessionId, kind: p.kind, cap: ['terminal.rw'], role: p.role,
    cols: p.cols, rows: p.rows, ...(p.cwd ? { cwd: p.cwd } : {}), pv: p.pv,
  };
  return { jwt: signJwt(deps.keys.active, 'dt-grant+jwt', claims), expires: new Date(exp * 1000) };
}

function requireReachable(deps: Deps, a: AccessRow, now: Date): { ws: NonNullable<ReturnType<typeof endpointJson>> } {
  if (a.status === 'revoked') throw new AppError('conflict', 'Device is revoked');
  if (effectiveStatus(a, now, deps.cfg.offlineAfterS) !== 'online') throw new AppError('device_offline', 'Device is offline');
  const ep = endpointJson(a);
  if (!ep) throw new AppError('endpoint_unavailable', 'Device has not published a tunnel endpoint');
  if (a.health_json?.remote_access === 'disabled') throw new AppError('endpoint_unavailable', 'Remote access is disabled on the host');
  return { ws: ep };
}

export function terminalRoutes(app: FastifyInstance, deps: Deps): void {
  const { db } = deps;

  const grantBody = (s: SessionJoin, g: { jwt: string; expires: Date }, ep: { ws_url: string; dev_only: boolean }) => ({
    session: sessionJson(s), grant: g.jwt, expires_at: g.expires.toISOString(),
    connection: { url: ep.ws_url, subprotocol: 'dt.terminal.v1' as const, dev_only: ep.dev_only },
  });

  defineRoute(app, deps, { op: 'createTerminalGrant', method: 'POST', url: '/api/v1/devices/:deviceId/terminal-grants', auth: 'user', handler: async (c) => {
    const b = parse(TerminalGrantRequest, c.body); const id = c.params.deviceId!; const uid = c.user.user.id;
    await rateHit(deps, db, `grant:user:${uid}`, 30, 60);
    const deny = async (code: 'forbidden' | 'not_found', reason: string, device?: string): Promise<AppError> => {
      await audit(db, c.now, { actor: uid, device: device ?? null, deviceProbe: id, type: 'grant.denied', outcome: 'denied', meta: { reason } });
      return new AppError(code, code === 'forbidden' ? 'Your role does not allow terminal access' : 'Device not found');
    };
    const res = await tx(db, async (q) => {
      const a = await getAccess(q, uid, id, c.now);
      if (!a) throw await deny('not_found', 'no_access');
      if (a.role === 'viewer') throw await deny('forbidden', 'viewer_role', id);
      const { ws } = requireReachable(deps, a, c.now);
      if (b.workspace_id) {
        const w = await q.query('SELECT 1 FROM workspaces WHERE id=$1 AND owner_user_id=$2', [b.workspace_id, uid]);
        if (!w.rows[0]) throw new AppError('not_found', 'Workspace not found');
      }
      for (const k of [`quota:user:${uid}`, `quota:device:${id}`].sort()) await advisoryLock(q, k);
      const cnt = (await q.query(
        `SELECT count(*) FILTER (WHERE device_id=$2)::int AS device_all,
                count(*) FILTER (WHERE initiating_user_id=$1 AND device_id=$2)::int AS user_device,
                count(*) FILTER (WHERE initiating_user_id=$1)::int AS user_all
           FROM terminal_sessions WHERE status = ANY($3) AND (device_id=$2 OR initiating_user_id=$1)`, [uid, id, [...LIVE]])).rows[0];
      const pol = policyOf(a);
      const quota = (scope: 'user' | 'device') => new AppError('quota_exceeded', `Too many live terminal sessions (${scope} limit)`, { scope }, { 'retry-after': '30' });
      if (cnt.device_all >= pol.max_sessions_per_device) { await audit(db, c.now, { actor: uid, device: id, type: 'grant.denied', outcome: 'denied', meta: { reason: 'quota', scope: 'device' } }); throw quota('device'); }
      if (cnt.user_device >= pol.max_sessions_per_user || cnt.user_all >= deps.cfg.maxLivePerUser) { await audit(db, c.now, { actor: uid, device: id, type: 'grant.denied', outcome: 'denied', meta: { reason: 'quota', scope: 'user' } }); throw quota('user'); }
      const sid = newId();
      await q.query(`INSERT INTO terminal_sessions(id, device_id, initiating_user_id, status, label, workspace_id, cwd, cols, rows, created_at) VALUES ($1,$2,$3,'starting',$4,$5,$6,$7,$8,$9)`,
        [sid, id, uid, b.label ?? null, b.workspace_id ?? null, b.cwd ?? null, b.cols, b.rows, c.now]);
      const g = await issueGrant(deps, q, c.now, { deviceId: id, userId: uid, sessionId: sid, kind: 'initial', role: a.role as 'owner' | 'operator', cols: b.cols, rows: b.rows, cwd: b.cwd, pv: a.policy_version });
      await audit(q, c.now, { actor: uid, device: id, type: 'grant.issued', meta: { kind: 'initial', session_id: sid, role: a.role } });
      return grantBody(await sessionById(q, sid), g, ws);
    });
    c.reply.code(201);
    return res;
  } });

  defineRoute(app, deps, { op: 'createReconnectGrant', method: 'POST', url: '/api/v1/terminal-sessions/:sessionId/reconnect-grants', auth: 'user', handler: async (c) => {
    const uid = c.user.user.id; const sid = c.params.sessionId!;
    await rateHit(deps, db, `reconnect:user:${uid}`, 60, 60);
    const res = await tx(db, async (q) => {
      const s = (await q.query('SELECT * FROM terminal_sessions WHERE id=$1 AND initiating_user_id=$2 FOR UPDATE', [sid, uid])).rows[0];
      if (!s) { await audit(db, c.now, { actor: uid, type: 'grant.denied', outcome: 'denied', meta: { reason: 'unknown_session', kind: 'reconnect' } }); throw new AppError('not_found', 'Session not found'); }
      const a = await getAccess(q, uid, s.device_id as string, c.now);
      if (!a) { await audit(db, c.now, { actor: uid, device: s.device_id, type: 'grant.denied', outcome: 'denied', meta: { reason: 'no_access', kind: 'reconnect' } }); throw new AppError('not_found', 'Session not found'); }
      if (a.role === 'viewer') throw new AppError('forbidden', 'Your role does not allow terminal access');
      if (!(LIVE as readonly string[]).includes(s.status as string)) throw new AppError('session_not_active', `Session is ${s.status}`);
      const { ws } = requireReachable(deps, a, c.now);
      await q.query(`UPDATE terminal_grants SET revoked_at=$2 WHERE session_id=$1 AND kind='reconnect' AND consumed_at IS NULL AND revoked_at IS NULL`, [sid, c.now]);
      const g = await issueGrant(deps, q, c.now, { deviceId: a.id, userId: uid, sessionId: sid, kind: 'reconnect', role: a.role as 'owner' | 'operator', cols: s.cols as number, rows: s.rows as number, pv: a.policy_version });
      await audit(q, c.now, { actor: uid, device: a.id, type: 'grant.issued', meta: { kind: 'reconnect', session_id: sid } });
      return grantBody(await sessionById(q, sid), g, ws);
    });
    c.reply.code(201);
    return res;
  } });

  defineRoute(app, deps, { op: 'listDeviceTerminalSessions', method: 'GET', url: '/api/v1/devices/:deviceId/terminal-sessions', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor); const uid = c.user.user.id; const id = c.params.deviceId!;
    const st = c.query.status;
    if (st !== undefined && !(TERMINAL_STATUSES as readonly unknown[]).includes(st)) throw new AppError('validation_failed', 'Invalid status', { fields: { status: 'unknown status' } });
    const a = await getAccess(db, uid, id, c.now);
    if (!a) { await audit(db, c.now, { actor: uid, deviceProbe: id, type: 'authz.denied', outcome: 'denied', meta: { resource: 'device_sessions', reason: 'no_access' } }); throw new AppError('not_found', 'Device not found'); }
    if (a.role === 'viewer') { await audit(db, c.now, { actor: uid, device: id, type: 'authz.denied', outcome: 'denied', meta: { resource: 'device_sessions', reason: 'viewer_role' } }); throw new AppError('forbidden', 'Viewers cannot list sessions'); }
    const r = await db.query(
      `SELECT ${SESSION_SELECT} FROM terminal_sessions s JOIN devices d ON d.id=s.device_id JOIN users u ON u.id=s.initiating_user_id
        WHERE s.device_id=$1 AND ($2::boolean OR s.initiating_user_id=$3) AND ($4::text IS NULL OR s.status=$4)
          AND ($5::timestamptz IS NULL OR (s.created_at, s.id) < ($5, $6::uuid)) ORDER BY s.created_at DESC, s.id DESC LIMIT $7`,
      [id, a.role === 'owner', uid, (st as string | undefined) ?? null, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as SessionJoin[], q.limit);
    return { items: p.items.map(sessionJson), next_cursor: p.next_cursor };
  } });

  defineRoute(app, deps, { op: 'terminateTerminalSession', method: 'POST', url: '/api/v1/terminal-sessions/:sessionId/terminate', auth: 'user', handler: async (c) => {
    const uid = c.user.user.id; const sid = c.params.sessionId!;
    const out = await tx(db, async (q) => {
      const s = (await q.query('SELECT * FROM terminal_sessions WHERE id=$1 FOR UPDATE', [sid])).rows[0];
      const notFound = async () => { await audit(db, c.now, { actor: uid, type: 'authz.denied', outcome: 'denied', meta: { resource: 'terminal_session', reason: 'no_access' } }); return new AppError('not_found', 'Session not found'); };
      if (!s) throw await notFound();
      const a = await getAccess(q, uid, s.device_id as string, c.now);
      const initiator = s.initiating_user_id === uid;
      if (!a) throw await notFound();
      if (a.role === 'viewer') throw new AppError('forbidden', 'Viewers cannot terminate sessions');
      if (a.role === 'operator' && !initiator) throw await notFound();
      if (s.status === 'terminating') return sid;
      if (!['starting', 'active', 'detached'].includes(s.status as string)) throw new AppError('session_not_active', `Session is already ${s.status}`);
      await q.query(`UPDATE terminal_grants SET revoked_at=$2 WHERE session_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, [sid, c.now]);
      if (s.status === 'starting') {
        await q.query(`UPDATE terminal_sessions SET status='terminated', end_reason='terminated', ended_at=$2 WHERE id=$1`, [sid, c.now]);
      } else {
        await q.query(`UPDATE terminal_sessions SET status='terminating' WHERE id=$1`, [sid]);
      }
      await emitEvent(q, c.now, s.device_id as string, 'session.terminate', { session_id: sid, reason: initiator ? 'user_requested' : 'owner_requested' });
      await audit(q, c.now, { actor: uid, subject: s.initiating_user_id as string, device: s.device_id as string, type: 'session.terminate_requested', meta: { session_id: sid, by_owner: !initiator } });
      return sid;
    });
    c.reply.code(202);
    return sessionJson(await sessionById(db, out));
  } });
}
export type { Ctx };
export { b64u };
