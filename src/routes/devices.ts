import type { FastifyInstance } from 'fastify';
import { AppError } from '../errors.js';
import type { Ctx, Deps } from '../ctx.js';
import { tx, type Queryable } from '../db.js';
import { hmacHex, newId, sha256Hex } from '../crypto.js';
import { defineRoute } from '../http.js';
import {
  ClaimRequest, DeviceUpdateRequest, PageQuery, PairingCodeRequest, ShareCreateRequest, WorkspacePatch, WorkspaceWrite, parse,
} from '../schemas.js';
import {
  audit, cutOffUser, decodeCursor, DEFAULT_POLICY, emitEvent, failCount, getAccess, iso, normalizePairingCode, pageOf, policyOf,
  rateHit, withIdempotency, LIVEISH, type AccessRow,
} from '../services.js';
import { auditJson, deviceJson, effectiveStatus, shareJson, workspaceJson, type ShareJoin, type WorkspaceRow } from '../serialize.js';
import { fingerprintOfB64u } from '../crypto.js';

export async function deviceView(deps: Deps, q: Queryable, userId: string, deviceId: string, now: Date) {
  const a = await getAccess(q, userId, deviceId, now);
  if (!a) return null;
  const o = (await q.query('SELECT display_name, email FROM users WHERE id=$1', [a.owner_user_id])).rows[0];
  return deviceJson({ ...a, owner_name: o.display_name, owner_email: o.email }, userId, now, deps.cfg.offlineAfterS);
}
async function requireAccess(q: Queryable, c: Ctx, deviceId: string): Promise<AccessRow> {
  const a = await getAccess(q, c.user.user.id, deviceId, c.now);
  if (!a) {
    await audit(q, c.now, { actor: c.user.user.id, deviceProbe: deviceId, type: 'authz.denied', outcome: 'denied', meta: { resource: 'device', reason: 'no_access' } });
    throw new AppError('not_found', 'Device not found');
  }
  return a;
}
async function requireOwner(q: Queryable, c: Ctx, deviceId: string): Promise<AccessRow> {
  const a = await requireAccess(q, c, deviceId);
  if (a.role !== 'owner') {
    await audit(q, c.now, { actor: c.user.user.id, device: deviceId, type: 'authz.denied', outcome: 'denied', meta: { reason: 'owner_required', role: a.role } });
    throw new AppError('forbidden', 'Only the device owner can do this');
  }
  return a;
}

export function deviceRoutes(app: FastifyInstance, deps: Deps): void {
  const { db } = deps;
  const failKey = (uid: string) => `claimfail:${uid}`;

  defineRoute(app, deps, { op: 'listDevices', method: 'GET', url: '/api/v1/devices', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    const uid = c.user.user.id;
    const r = await db.query(
      `SELECT d.*, CASE WHEN d.owner_user_id=$1 THEN 'owner' ELSE s.role END AS role, u.display_name AS owner_name, u.email AS owner_email
         FROM devices d JOIN users u ON u.id=d.owner_user_id
         LEFT JOIN device_shares s ON s.device_id=d.id AND s.invited_user_id=$1 AND s.status='active' AND (s.expires_at IS NULL OR s.expires_at > $2)
        WHERE d.status <> 'pending' AND (d.owner_user_id=$1 OR (s.id IS NOT NULL AND d.status <> 'revoked'))
          AND ($3::timestamptz IS NULL OR (d.created_at, d.id) < ($3, $4::uuid))
        ORDER BY d.created_at DESC, d.id DESC LIMIT $5`, [uid, c.now, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as { created_at: Date; id: string }[], q.limit);
    return { items: (p.items as unknown as Parameters<typeof deviceJson>[0][]).map((d) => deviceJson(d, uid, c.now, deps.cfg.offlineAfterS)), next_cursor: p.next_cursor };
  } });

  // ----- claim -----
  type CodeRow = { id: string; device_id: string; expires_at: Date; consumed_at: Date | null; platform: string; hostname: string; agent_version: string | null; public_key: string };
  async function lookupCode(q: Queryable, c: Ctx, raw: string, forUpdate: boolean): Promise<CodeRow> {
    const uid = c.user.user.id;
    await rateHit(deps, db, `claim:user:${uid}`, 10, 60);
    await rateHit(deps, db, `claim:ip:${c.req.ip}`, 30, 60);
    const f = await failCount(deps, db, failKey(uid), 900);
    if (f.count >= 5 * deps.cfg.rateLimitScale) throw new AppError('rate_limited', 'Too many failed pairing attempts', undefined, { 'retry-after': String(f.retry) });
    const code = normalizePairingCode(raw);
    if (!code) throw new AppError('validation_failed', 'Pairing code format is invalid', { fields: { pairing_code: 'invalid format' } });
    const row = (await q.query(
      `SELECT pc.id, pc.device_id, pc.expires_at, pc.consumed_at, d.platform, d.hostname, d.agent_version, d.public_key
         FROM device_pairing_codes pc JOIN devices d ON d.id=pc.device_id
        WHERE pc.code_hash=$1 AND pc.superseded_at IS NULL ORDER BY pc.created_at DESC LIMIT 1 ${forUpdate ? 'FOR UPDATE OF pc' : ''}`,
      [hmacHex(deps.cfg.pairingPepper, code)])).rows[0] as CodeRow | undefined;
    const fail = async (e: AppError) => { await rateHit(deps, db, failKey(uid), 1_000_000, 900); await audit(db, c.now, { actor: uid, type: 'authz.denied', outcome: 'denied', meta: { resource: 'pairing_code', reason: e.code } }); return e; };
    if (!row) throw await fail(new AppError('not_found', 'Pairing code not found'));
    if (row.consumed_at) throw await fail(new AppError('pairing_code_used', 'Pairing code was already used'));
    if (row.expires_at <= c.now) throw await fail(new AppError('pairing_code_expired', 'Pairing code has expired'));
    return row;
  }

  defineRoute(app, deps, { op: 'previewDeviceClaim', method: 'POST', url: '/api/v1/devices/claim/preview', auth: 'user', handler: async (c) => {
    const b = parse(PairingCodeRequest, c.body);
    const row = await lookupCode(db, c, b.pairing_code, false);
    return { platform: row.platform, hostname: row.hostname, agent_version: row.agent_version ?? 'unknown', fingerprint: fingerprintOfB64u(row.public_key), expires_at: row.expires_at.toISOString() };
  } });

  defineRoute(app, deps, { op: 'claimDevice', method: 'POST', url: '/api/v1/devices/claim', auth: 'user', handler: async (c) => {
    const b = parse(ClaimRequest, c.body);
    const idem = c.req.headers['idempotency-key'];
    if (idem !== undefined && (typeof idem !== 'string' || idem.length < 1 || idem.length > 64)) throw new AppError('validation_failed', 'Invalid Idempotency-Key', { fields: { 'Idempotency-Key': '1-64 chars' } });
    const uid = c.user.user.id;
    const reqHash = sha256Hex(JSON.stringify([normalizePairingCode(b.pairing_code), b.name]));
    const res = await tx(db, (q) => withIdempotency(deps, q, uid, 'claim', idem as string | undefined, reqHash, async () => {
      const row = await lookupCode(q, c, b.pairing_code, true);
      const used = await q.query(`UPDATE device_pairing_codes SET consumed_at=$2 WHERE id=$1 AND consumed_at IS NULL AND superseded_at IS NULL AND expires_at > $2 RETURNING id`, [row.id, c.now]);
      if (!used.rows[0]) throw new AppError('pairing_code_used', 'Pairing code was already used');
      await q.query(`UPDATE devices SET owner_user_id=$2, name=$3, status='offline', claimed_at=$4, updated_at=$4 WHERE id=$1 AND status='pending'`, [row.device_id, uid, b.name, c.now]);
      await audit(q, c.now, { actor: uid, device: row.device_id, type: 'device.claimed' });
      return { status: 201, body: (await deviceView(deps, q, uid, row.device_id, c.now))! };
    }));
    c.reply.code(res.status);
    return res.body;
  } });

  defineRoute(app, deps, { op: 'getDevice', method: 'GET', url: '/api/v1/devices/:deviceId', auth: 'user', handler: async (c) => {
    const v = await deviceView(deps, db, c.user.user.id, c.params.deviceId!, c.now);
    if (!v) { await audit(db, c.now, { actor: c.user.user.id, deviceProbe: c.params.deviceId, type: 'authz.denied', outcome: 'denied', meta: { resource: 'device', reason: 'no_access' } }); throw new AppError('not_found', 'Device not found'); }
    return v;
  } });

  defineRoute(app, deps, { op: 'updateDevice', method: 'PATCH', url: '/api/v1/devices/:deviceId', auth: 'user', handler: async (c) => {
    const b = parse(DeviceUpdateRequest, c.body); const id = c.params.deviceId!;
    return tx(db, async (q) => {
      const a = await requireOwner(q, c, id);
      if (a.status === 'revoked') throw new AppError('conflict', 'Device is revoked');
      if (b.name !== undefined && b.name !== a.name) {
        await q.query('UPDATE devices SET name=$2, updated_at=$3 WHERE id=$1', [id, b.name, c.now]);
        await audit(q, c.now, { actor: c.user.user.id, device: id, type: 'device.renamed' });
      }
      if (b.policy) {
        const merged = { ...DEFAULT_POLICY, ...a.policy_json, ...b.policy };
        await q.query('UPDATE devices SET policy_json=$2, policy_version=policy_version+1, updated_at=$3 WHERE id=$1', [id, JSON.stringify(merged), c.now]);
        await emitEvent(q, c.now, id, 'policy.refresh', {});
        await audit(q, c.now, { actor: c.user.user.id, device: id, type: 'device.policy_changed', meta: { fields: Object.keys(b.policy) } });
      }
      return (await deviceView(deps, q, c.user.user.id, id, c.now))!;
    });
  } });

  defineRoute(app, deps, { op: 'revokeDevice', method: 'DELETE', url: '/api/v1/devices/:deviceId', auth: 'user', fresh: true, handler: async (c) => {
    const id = c.params.deviceId!;
    return tx(db, async (q) => {
      const a = await requireOwner(q, c, id);
      if (a.status !== 'revoked') {
        await q.query(`UPDATE devices SET status='revoked', revoked_at=$2, updated_at=$2, endpoint_url=NULL, endpoint_provider=NULL, endpoint_updated_at=NULL WHERE id=$1`, [id, c.now]);
        await q.query(`UPDATE terminal_sessions SET status='terminated', end_reason='revoked', ended_at=$2 WHERE device_id=$1 AND status = ANY($3)`, [id, c.now, [...LIVEISH]]);
        await q.query(`UPDATE terminal_grants SET revoked_at=$2 WHERE device_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, [id, c.now]);
        await q.query(`UPDATE device_shares SET status='revoked', revoked_at=$2 WHERE device_id=$1 AND status IN ('pending','active')`, [id, c.now]);
        await q.query(`UPDATE device_pairing_codes SET superseded_at=$2 WHERE device_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL`, [id, c.now]);
        // Hosts learn about revocation via 401 device_revoked on their next signed request; the event is kept for completeness.
        await emitEvent(q, c.now, id, 'device.revoked', { reason: 'owner_revoked' });
        await audit(q, c.now, { actor: c.user.user.id, device: id, type: 'device.revoked' });
      }
      return (await deviceView(deps, q, c.user.user.id, id, c.now))!;
    });
  } });

  // ----- device-scoped audit -----
  defineRoute(app, deps, { op: 'listDeviceAuditEvents', method: 'GET', url: '/api/v1/devices/:deviceId/audit-events', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    await requireOwner(db, c, c.params.deviceId!);
    const r = await db.query(
      `SELECT * FROM audit_events WHERE device_id=$1 AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3::uuid)) ORDER BY created_at DESC, id DESC LIMIT $4`,
      [c.params.deviceId, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as { created_at: Date; id: string }[], q.limit);
    return { items: (p.items as unknown as Parameters<typeof auditJson>[0][]).map(auditJson), next_cursor: p.next_cursor };
  } });

  // ----- sharing -----
  const shareSelect = `s.id, s.device_id, s.invited_email, s.invited_user_id, u.display_name AS iname, s.role, s.status, s.expires_at, s.created_at, s.accepted_at`;

  defineRoute(app, deps, { op: 'createShare', method: 'POST', url: '/api/v1/devices/:deviceId/shares', auth: 'user', fresh: true, handler: async (c) => {
    const b = parse(ShareCreateRequest, c.body); const id = c.params.deviceId!; const uid = c.user.user.id;
    const idem = c.req.headers['idempotency-key'];
    if (idem !== undefined && (typeof idem !== 'string' || idem.length < 1 || idem.length > 64)) throw new AppError('validation_failed', 'Invalid Idempotency-Key', { fields: { 'Idempotency-Key': '1-64 chars' } });
    await rateHit(deps, db, `share:user:${uid}`, 20, 3600);
    const exp = b.expires_at ? new Date(b.expires_at) : null;
    if (exp && exp <= c.now) throw new AppError('validation_failed', 'expires_at must be in the future', { fields: { expires_at: 'must be in the future' } });
    const res = await tx(db, (q) => withIdempotency(deps, q, uid, `share:${id}`, idem as string | undefined, sha256Hex(JSON.stringify([b.email, b.role, exp?.toISOString() ?? null])), async () => {
      const a = await requireOwner(q, c, id);
      if (a.status === 'revoked') throw new AppError('conflict', 'Device is revoked');
      const inv = (await q.query(`SELECT id, display_name FROM users WHERE email=$1 AND email_verified_at IS NOT NULL AND status='active'`, [b.email])).rows[0];
      if (!inv) throw new AppError('user_not_found', 'No verified account with that email');
      if (inv.id === uid) throw new AppError('conflict', 'You already own this device');
      await q.query(`UPDATE device_shares SET status='expired' WHERE device_id=$1 AND invited_user_id=$2 AND status IN ('pending','active') AND expires_at IS NOT NULL AND expires_at <= $3`, [id, inv.id, c.now]);
      const sid = newId();
      try {
        await q.query(`INSERT INTO device_shares(id, device_id, invited_user_id, invited_email, role, status, created_by_user_id, expires_at, created_at) VALUES ($1,$2,$3,$4,$5,'pending',$6,$7,$8)`,
          [sid, id, inv.id, b.email, b.role, uid, exp, c.now]);
      } catch (e) {
        if ((e as { code?: string }).code === '23505') throw new AppError('already_shared', 'Device is already shared with this user');
        throw e;
      }
      await audit(q, c.now, { actor: uid, subject: inv.id as string, device: id, type: 'share.invited', meta: { role: b.role, share_id: sid } });
      const row = (await q.query(`SELECT ${shareSelect} FROM device_shares s JOIN users u ON u.id=s.invited_user_id WHERE s.id=$1`, [sid])).rows[0] as ShareJoin;
      return { status: 201, body: shareJson(row, c.now) };
    }));
    c.reply.code(res.status);
    return res.body;
  } });

  defineRoute(app, deps, { op: 'listShares', method: 'GET', url: '/api/v1/devices/:deviceId/shares', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    await requireOwner(db, c, c.params.deviceId!);
    const r = await db.query(
      `SELECT ${shareSelect} FROM device_shares s JOIN users u ON u.id=s.invited_user_id WHERE s.device_id=$1
          AND ($2::timestamptz IS NULL OR (s.created_at, s.id) < ($2, $3::uuid)) ORDER BY s.created_at DESC, s.id DESC LIMIT $4`,
      [c.params.deviceId, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as { created_at: Date; id: string }[], q.limit);
    return { items: (p.items as unknown as ShareJoin[]).map((s) => shareJson(s, c.now)), next_cursor: p.next_cursor };
  } });

  defineRoute(app, deps, { op: 'revokeShare', method: 'DELETE', url: '/api/v1/devices/:deviceId/shares/:shareId', auth: 'user', fresh: true, handler: async (c) => {
    const id = c.params.deviceId!;
    await tx(db, async (q) => {
      await requireOwner(q, c, id);
      const s = (await q.query('SELECT id, invited_user_id, status FROM device_shares WHERE id=$1 AND device_id=$2 FOR UPDATE', [c.params.shareId, id])).rows[0];
      if (!s) throw new AppError('not_found', 'Share not found');
      if (s.status === 'revoked') return;
      await q.query(`UPDATE device_shares SET status='revoked', revoked_at=$2 WHERE id=$1`, [s.id, c.now]);
      await cutOffUser(q, c.now, id, s.invited_user_id as string, 'share_revoked');
      await audit(q, c.now, { actor: c.user.user.id, subject: s.invited_user_id as string, device: id, type: 'share.revoked', meta: { share_id: s.id } });
    });
    c.reply.code(204);
  } });

  defineRoute(app, deps, { op: 'acceptShare', method: 'POST', url: '/api/v1/shares/:shareId/accept', auth: 'user', handler: async (c) => {
    const uid = c.user.user.id;
    return tx(db, async (q) => {
      const s = (await q.query(
        `SELECT s.*, d.status AS dstatus FROM device_shares s JOIN devices d ON d.id=s.device_id WHERE s.id=$1 AND s.invited_user_id=$2 FOR UPDATE OF s`, [c.params.shareId, uid])).rows[0];
      if (!s || s.dstatus === 'revoked') throw new AppError('not_found', 'Invitation not found');
      if (s.status !== 'pending') throw new AppError('conflict', `Invitation is ${s.status}`);
      if (s.expires_at && s.expires_at <= c.now) throw new AppError('token_expired', 'Invitation has expired');
      await q.query(`UPDATE device_shares SET status='active', accepted_at=$2 WHERE id=$1`, [s.id, c.now]);
      await audit(q, c.now, { actor: uid, device: s.device_id as string, type: 'share.accepted', meta: { share_id: s.id, role: s.role } });
      return (await deviceView(deps, q, uid, s.device_id as string, c.now))!;
    });
  } });

  defineRoute(app, deps, { op: 'declineShare', method: 'POST', url: '/api/v1/shares/:shareId/decline', auth: 'user', handler: async (c) => {
    const uid = c.user.user.id;
    await tx(db, async (q) => {
      const s = (await q.query('SELECT * FROM device_shares WHERE id=$1 AND invited_user_id=$2 FOR UPDATE', [c.params.shareId, uid])).rows[0];
      if (!s) throw new AppError('not_found', 'Invitation not found');
      if (s.status !== 'pending') throw new AppError('conflict', `Invitation is ${s.status}`);
      await q.query(`UPDATE device_shares SET status='declined' WHERE id=$1`, [s.id]);
      await audit(q, c.now, { actor: uid, device: s.device_id as string, type: 'share.declined', meta: { share_id: s.id } });
    });
    c.reply.code(204);
  } });

  // ----- workspaces -----
  const WS_MAX = 200;
  async function checkWorkspaceRefs(q: Queryable, c: Ctx, deviceId: string | null | undefined, tabs: { session_id?: string | null }[] | undefined) {
    if (deviceId) {
      const a = await getAccess(q, c.user.user.id, deviceId, c.now);
      if (!a || a.status === 'revoked') throw new AppError('not_found', 'Device not found');
    }
    const ids = (tabs ?? []).map((t) => t.session_id).filter((x): x is string => !!x);
    if (ids.length) {
      const r = await q.query('SELECT count(*)::int AS n FROM terminal_sessions WHERE id = ANY($1::uuid[]) AND initiating_user_id=$2', [ids, c.user.user.id]);
      if ((r.rows[0].n as number) !== new Set(ids).size) throw new AppError('validation_failed', 'Unknown session_id in tabs', { fields: { tabs: 'references a session that is not yours' } });
    }
  }
  const WS_COLS = 'id, name, device_id, tabs, created_at, updated_at';
  defineRoute(app, deps, { op: 'listWorkspaces', method: 'GET', url: '/api/v1/workspaces', auth: 'user', handler: async (c) => {
    const q = parse(PageQuery, c.query); const cur = decodeCursor(q.cursor);
    const r = await db.query(`SELECT ${WS_COLS} FROM workspaces WHERE owner_user_id=$1 AND ($2::timestamptz IS NULL OR (created_at, id) < ($2, $3::uuid)) ORDER BY created_at DESC, id DESC LIMIT $4`,
      [c.user.user.id, cur?.t ?? null, cur?.id ?? null, q.limit + 1]);
    const p = pageOf(r.rows as WorkspaceRow[], q.limit);
    return { items: p.items.map(workspaceJson), next_cursor: p.next_cursor };
  } });
  defineRoute(app, deps, { op: 'createWorkspace', method: 'POST', url: '/api/v1/workspaces', auth: 'user', handler: async (c) => {
    const b = parse(WorkspaceWrite, c.body); const uid = c.user.user.id;
    await checkWorkspaceRefs(db, c, b.device_id, b.tabs);
    const n = (await db.query('SELECT count(*)::int AS n FROM workspaces WHERE owner_user_id=$1', [uid])).rows[0].n as number;
    if (n >= WS_MAX) throw new AppError('validation_failed', 'Workspace limit reached', { fields: { _: `at most ${WS_MAX} workspaces` } });
    const r = await db.query(`INSERT INTO workspaces(id, owner_user_id, name, device_id, tabs, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$6) RETURNING ${WS_COLS}`,
      [newId(), uid, b.name, b.device_id ?? null, JSON.stringify(b.tabs ?? []), c.now]);
    c.reply.code(201);
    return workspaceJson(r.rows[0] as WorkspaceRow);
  } });
  defineRoute(app, deps, { op: 'getWorkspace', method: 'GET', url: '/api/v1/workspaces/:workspaceId', auth: 'user', handler: async (c) => {
    const r = await db.query(`SELECT ${WS_COLS} FROM workspaces WHERE id=$1 AND owner_user_id=$2`, [c.params.workspaceId, c.user.user.id]);
    if (!r.rows[0]) throw new AppError('not_found', 'Workspace not found');
    return workspaceJson(r.rows[0] as WorkspaceRow);
  } });
  defineRoute(app, deps, { op: 'updateWorkspace', method: 'PATCH', url: '/api/v1/workspaces/:workspaceId', auth: 'user', handler: async (c) => {
    const b = parse(WorkspacePatch, c.body); const uid = c.user.user.id;
    const cur = (await db.query(`SELECT ${WS_COLS} FROM workspaces WHERE id=$1 AND owner_user_id=$2`, [c.params.workspaceId, uid])).rows[0] as WorkspaceRow | undefined;
    if (!cur) throw new AppError('not_found', 'Workspace not found');
    await checkWorkspaceRefs(db, c, b.device_id, b.tabs);
    const r = await db.query(
      `UPDATE workspaces SET name=$3, device_id=$4, tabs=$5, updated_at=$6 WHERE id=$1 AND owner_user_id=$2 RETURNING ${WS_COLS}`,
      [cur.id, uid, b.name ?? cur.name, b.device_id === undefined ? cur.device_id : b.device_id, JSON.stringify(b.tabs ?? cur.tabs), c.now]);
    return workspaceJson(r.rows[0] as WorkspaceRow);
  } });
  defineRoute(app, deps, { op: 'deleteWorkspace', method: 'DELETE', url: '/api/v1/workspaces/:workspaceId', auth: 'user', handler: async (c) => {
    const r = await db.query('DELETE FROM workspaces WHERE id=$1 AND owner_user_id=$2', [c.params.workspaceId, c.user.user.id]);
    if (!r.rowCount) throw new AppError('not_found', 'Workspace not found');
    c.reply.code(204);
  } });
}
export { policyOf, iso, effectiveStatus };
