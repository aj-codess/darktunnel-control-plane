import { isIP } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { AppError } from '../errors.js';
import type { Config } from '../config.js';
import type { Deps, DeviceRow } from '../ctx.js';
import { tx } from '../db.js';
import {
  ed25519Verify, fingerprint, fingerprintNoSpaces, fromB64u, hmacHex, newId, parsePublicKeyB64u, rotateProofMessage, signJwt,
} from '../crypto.js';
import { defineRoute } from '../http.js';
import {
  AuthorizeRequest, EndpointUpdateRequest, HeartbeatRequest, HostEnrollRequest, HostPairingCodeRequest, RotateKeyRequest,
  SessionEventRequest, parse,
} from '../schemas.js';
import { audit, DEFAULT_POLICY, getAccess, iso, LIVE, LIVEISH, normalizePairingCode, policyOf, rateHit } from '../services.js';
import { endpointJson } from '../serialize.js';

const PAIRING_TTL_S = 5 * 60;
const HOST_BODY_LIMIT = 64 * 1024;
const GRANT_CONSUME_GRACE_MS = 10_000;

export function validateEndpoint(cfg: Pick<Config, 'allowQuickTunnel' | 'endpointAllowedDomains'>, raw: string, provider: 'quick_tunnel' | 'named_tunnel'): string {
  const bad = (m: string) => new AppError('validation_failed', 'Endpoint rejected by policy', { fields: { url: m } });
  if (/\s/.test(raw)) throw bad('must not contain whitespace');
  let u: URL;
  try { u = new URL(raw); } catch { throw bad('not a valid URL'); }
  if (u.protocol !== 'https:') throw bad('must use https');
  if (u.username || u.password) throw bad('must not contain credentials');
  if (u.port !== '') throw bad('custom ports are not allowed');
  if (u.pathname !== '/' || u.search || u.hash) throw bad('must be an origin with path /');
  const host = u.hostname.toLowerCase();
  if (isIP(host) || host.startsWith('[') || host === 'localhost' || host.endsWith('.') || host.length > 253) throw bad('must be a public DNS name');
  const labels = host.split('.');
  if (labels.length < 2 || !labels.every((l) => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(l))) throw bad('invalid hostname');
  if (/^\d+$/.test(labels[labels.length - 1]!)) throw bad('invalid hostname');
  if (provider === 'quick_tunnel') {
    if (!cfg.allowQuickTunnel) throw bad('Quick Tunnel endpoints are disabled on this control plane');
    if (!/^[a-z0-9-]+\.trycloudflare\.com$/.test(host)) throw bad('quick_tunnel hostname must be *.trycloudflare.com');
  } else if (!cfg.endpointAllowedDomains.some((d) => host.endsWith(`.${d}`))) {
    throw bad('hostname is not under an allowed tunnel domain');
  }
  return `https://${host}/`;
}

export function hostRoutes(app: FastifyInstance, deps: Deps): void {
  const { db } = deps;
  const dev = (c: { host: { device?: DeviceRow } }): DeviceRow => c.host.device!;

  defineRoute(app, deps, { op: 'hostRegisterPairingCode', method: 'POST', url: '/api/v1/host/devices/pairing-codes', auth: 'hostkey', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(HostPairingCodeRequest, c.body);
    await rateHit(deps, db, `pair:ip:${c.req.ip}`, 5, 60);
    await rateHit(deps, db, `pair:key:${c.host.rateKey}`, 3, 3600);
    if (b.public_key !== c.host.keyB64u) throw new AppError('validation_failed', 'public_key must match X-DT-Key', { fields: { public_key: 'mismatch' } });
    const code = normalizePairingCode(b.code);
    if (!code) throw new AppError('validation_failed', 'Bad pairing code', { fields: { code: 'invalid' } });
    const expires = new Date(c.now.getTime() + PAIRING_TTL_S * 1000);
    const deviceId = await tx(db, async (q) => {
      await q.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [`pair:${b.public_key}`]);
      const ex = (await q.query('SELECT id, status FROM devices WHERE public_key=$1 FOR UPDATE', [b.public_key])).rows[0];
      let id: string;
      if (ex) {
        if (ex.status !== 'pending') throw new AppError('conflict', 'This device key is already registered');
        id = ex.id as string;
        await q.query('UPDATE devices SET platform=$2, hostname=$3, agent_version=$4, updated_at=$5 WHERE id=$1', [id, b.platform, b.hostname, b.agent_version, c.now]);
        await q.query('UPDATE device_pairing_codes SET superseded_at=$2 WHERE device_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL', [id, c.now]);
      } else {
        id = newId();
        await q.query(
          `INSERT INTO devices(id, name, platform, hostname, agent_version, public_key, status, policy_json, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,$8,$8)`,
          [id, b.hostname.slice(0, 80), b.platform, b.hostname, b.agent_version, b.public_key, JSON.stringify(DEFAULT_POLICY), c.now]);
      }
      try {
        await q.query('INSERT INTO device_pairing_codes(id, device_id, code_hash, expires_at, created_at) VALUES ($1,$2,$3,$4,$5)',
          [newId(), id, hmacHex(deps.cfg.pairingPepper, code), expires, c.now]);
      } catch (e) {
        if ((e as { code?: string }).code === '23505') throw new AppError('conflict', 'Pairing code collision; generate a new code');
        throw e;
      }
      await audit(q, c.now, { actor: null, device: id, type: 'device.pairing_registered', meta: { fingerprint: fingerprintNoSpaces(c.host.keyRaw).slice(0, 8) } });
      return id;
    });
    c.reply.code(201);
    return { device_id: deviceId, expires_at: expires.toISOString() };
  } });

  defineRoute(app, deps, { op: 'hostPollEnrollment', method: 'POST', url: '/api/v1/host/devices/enroll', auth: 'hostkey', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(HostEnrollRequest, c.body);
    const d = (await db.query('SELECT * FROM devices WHERE id=$1 AND public_key=$2', [b.device_id, c.host.keyB64u])).rows[0] as DeviceRow | undefined;
    if (!d) throw new AppError('not_found', 'Unknown pairing');
    if (d.status === 'revoked') throw new AppError('device_revoked', 'Device has been revoked');
    if (d.status === 'pending') {
      const code = (await db.query('SELECT expires_at FROM device_pairing_codes WHERE device_id=$1 AND superseded_at IS NULL AND consumed_at IS NULL ORDER BY created_at DESC LIMIT 1', [d.id])).rows[0];
      if (!code || code.expires_at <= c.now) throw new AppError('pairing_code_expired', 'Pairing code expired before it was claimed');
      return { status: 'pending' };
    }
    const iat = Math.floor(c.now.getTime() / 1000);
    const enrollment = signJwt(deps.keys.active, 'dt-enroll+jwt', {
      iss: deps.cfg.issuer, aud: `dt-host:${d.id}`, sub: d.id, owner_user_id: d.owner_user_id, device_key_fp: fingerprintNoSpaces(c.host.keyRaw), iat, exp: iat + 600,
    });
    return { status: 'enrolled', enrollment };
  } });

  defineRoute(app, deps, { op: 'hostHeartbeat', method: 'POST', url: '/api/v1/host/devices/heartbeat', auth: 'host', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(HeartbeatRequest, c.body); const d0 = dev(c);
    return tx(db, async (q) => {
      const dr = (await q.query(
        `UPDATE devices SET last_seen_at=$2, status='online', agent_version=$3, health_json=$4, updated_at=$2 WHERE id=$1 AND status <> 'revoked' RETURNING *`,
        [d0.id, c.now, b.agent_version, JSON.stringify(b.health)])).rows[0] as DeviceRow | undefined;
      if (!dr) throw new AppError('device_revoked', 'Device has been revoked');
      if (b.ack_event_ids.length) await q.query('UPDATE device_control_events SET acked_at=$3 WHERE device_id=$1 AND id = ANY($2::bigint[]) AND acked_at IS NULL', [d0.id, b.ack_event_ids, c.now]);
      // Reconcile CP's view with the host's list of live PTYs (host is authoritative).
      const live = new Set(b.live_session_ids);
      const rows = (await q.query(`SELECT id, status, missing_count, created_at FROM terminal_sessions WHERE device_id=$1 AND status = ANY($2) FOR UPDATE`, [d0.id, [...LIVEISH]])).rows;
      for (const s of rows) {
        if (live.has(s.id as string)) { if (s.missing_count) await q.query('UPDATE terminal_sessions SET missing_count=0 WHERE id=$1', [s.id]); continue; }
        if (c.now.getTime() - (s.created_at as Date).getTime() < 30_000) continue;
        const n = (s.missing_count as number) + 1;
        if (n < 2) { await q.query('UPDATE terminal_sessions SET missing_count=$2 WHERE id=$1', [s.id, n]); continue; }
        const terminating = s.status === 'terminating';
        // A session that never reported `started` has no PTY to have lost: it failed to start.
        const finalStatus = terminating ? 'terminated' : s.status === 'starting' ? 'failed' : 'lost';
        await q.query(`UPDATE terminal_sessions SET status=$2, end_reason=$3, ended_at=$4, missing_count=$5 WHERE id=$1`, [s.id, finalStatus, finalStatus, c.now, n]);
        await q.query(`UPDATE terminal_grants SET revoked_at=$2 WHERE session_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, [s.id, c.now]);
        await audit(q, c.now, { device: d0.id, type: terminating ? 'session.terminated' : finalStatus === 'failed' ? 'session.failed' : 'session.lost', meta: { session_id: s.id, reconciled: true } });
      }
      const ev = (await q.query(`SELECT id::int AS id, type, data, created_at FROM device_control_events WHERE device_id=$1 AND acked_at IS NULL ORDER BY id LIMIT 100`, [d0.id])).rows;
      const liveCount = (await q.query(`SELECT count(*)::int AS n FROM terminal_sessions WHERE device_id=$1 AND status = ANY($2)`, [d0.id, [...LIVEISH]])).rows[0].n as number;
      return {
        server_time: c.now.toISOString(), next_heartbeat_in_s: liveCount > 0 || ev.length > 0 ? 5 : 30, policy: policyOf(dr),
        events: ev.map((e) => ({ id: e.id as number, type: e.type as string, created_at: (e.created_at as Date).toISOString(), data: e.data as Record<string, string> })),
      };
    });
  } });

  defineRoute(app, deps, { op: 'hostUpdateEndpoint', method: 'PATCH', url: '/api/v1/host/devices/:deviceId/endpoint', auth: 'host', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(EndpointUpdateRequest, c.body); const d0 = dev(c);
    if (c.params.deviceId !== d0.id) throw new AppError('forbidden', 'Device mismatch');
    const url = validateEndpoint(deps.cfg, b.url, b.provider);
    const r = await db.query(`UPDATE devices SET endpoint_url=$2, endpoint_provider=$3, endpoint_updated_at=$4, updated_at=$4 WHERE id=$1 RETURNING endpoint_url, endpoint_provider, endpoint_updated_at`, [d0.id, url, b.provider, c.now]);
    await audit(db, c.now, { device: d0.id, type: 'device.endpoint_changed', meta: { provider: b.provider, dev_only: b.provider === 'quick_tunnel' } });
    return endpointJson(r.rows[0])!;
  } });

  defineRoute(app, deps, { op: 'hostRotateKey', method: 'POST', url: '/api/v1/host/devices/rotate-key', auth: 'host', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(RotateKeyRequest, c.body); const d0 = dev(c);
    const np = parsePublicKeyB64u(b.new_public_key);
    const proof = fromB64u(b.new_key_proof);
    if (!np || !proof) throw new AppError('validation_failed', 'Malformed key material', { fields: { new_public_key: 'invalid' } });
    if (!ed25519Verify(np.key, rotateProofMessage(d0.id, b.new_public_key), proof)) throw new AppError('signature_invalid', 'Proof of possession of the new key failed');
    try {
      await db.query('UPDATE devices SET public_key=$2, updated_at=$3 WHERE id=$1', [d0.id, b.new_public_key, c.now]);
    } catch (e) {
      if ((e as { code?: string }).code === '23505') throw new AppError('conflict', 'Key already in use');
      throw e;
    }
    await audit(db, c.now, { device: d0.id, type: 'device.key_rotated', meta: { fingerprint: fingerprintNoSpaces(np.raw).slice(0, 8) } });
    return { rotated_at: c.now.toISOString(), fingerprint: fingerprint(np.raw) };
  } });

  defineRoute(app, deps, { op: 'hostAuthorizeSession', method: 'POST', url: '/api/v1/host/terminal-sessions/:sessionId/authorize', auth: 'host', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(AuthorizeRequest, c.body); const d0 = dev(c); const sid = c.params.sessionId!;
    const denyDb = async (reason: string, uid?: string, code: 'grant_denied' | 'grant_already_consumed' = 'grant_denied'): Promise<AppError> => {
      await audit(db, c.now, { actor: uid ?? null, device: d0.id, type: 'grant.denied', outcome: 'denied', meta: { reason, session_id: sid, kind: b.kind } });
      return code === 'grant_denied' ? new AppError('grant_denied', 'Grant refused', { reason }) : new AppError('grant_already_consumed', 'Grant was already used');
    };
    return tx(db, async (q) => {
      const s = (await q.query('SELECT * FROM terminal_sessions WHERE id=$1 AND device_id=$2 FOR UPDATE', [sid, d0.id])).rows[0];
      if (!s) throw new AppError('not_found', 'Session not found');
      const g = (await q.query('SELECT * FROM terminal_grants WHERE jti=$1 FOR UPDATE', [b.jti])).rows[0];
      if (!g || g.session_id !== sid || g.device_id !== d0.id || g.user_id !== b.user_id || g.kind !== b.kind) throw await denyDb('wrong_session', b.user_id);
      if (g.consumed_at) throw await denyDb('consumed', b.user_id, 'grant_already_consumed');
      if (g.revoked_at) throw await denyDb('revoked', b.user_id);
      if ((g.expires_at as Date).getTime() + GRANT_CONSUME_GRACE_MS < c.now.getTime()) throw await denyDb('expired', b.user_id);
      const u = (await q.query('SELECT status FROM users WHERE id=$1', [b.user_id])).rows[0];
      if (!u || u.status !== 'active') throw await denyDb('user_disabled', b.user_id);
      const a = await getAccess(q, b.user_id, d0.id, c.now);
      if (!a) {
        const sh = (await q.query(`SELECT 1 FROM device_shares WHERE device_id=$1 AND invited_user_id=$2 AND status='active' AND expires_at <= $3`, [d0.id, b.user_id, c.now])).rows[0];
        throw await denyDb(sh ? 'expired_share' : 'revoked', b.user_id);
      }
      if (a.role === 'viewer') throw await denyDb('role', b.user_id);
      if (s.initiating_user_id !== b.user_id) throw await denyDb('wrong_session', b.user_id);
      const okStatus = b.kind === 'initial' ? s.status === 'starting' : (LIVE as readonly string[]).includes(s.status as string);
      if (!okStatus) throw await denyDb('session_not_active', b.user_id);
      const pol = policyOf(a);
      if (b.kind === 'initial') {
        const n = (await q.query(
          `SELECT count(*) FILTER (WHERE initiating_user_id=$2)::int AS u, count(*)::int AS d FROM terminal_sessions WHERE device_id=$1 AND status = ANY($3)`, [d0.id, b.user_id, [...LIVE]])).rows[0];
        if (n.u > pol.max_sessions_per_user || n.d > pol.max_sessions_per_device) throw await denyDb('quota', b.user_id);
      }
      const used = await q.query('UPDATE terminal_grants SET consumed_at=$2 WHERE jti=$1 AND consumed_at IS NULL AND revoked_at IS NULL RETURNING jti', [b.jti, c.now]);
      if (!used.rows[0]) throw await denyDb('consumed', b.user_id, 'grant_already_consumed');
      await audit(q, c.now, { actor: b.user_id, device: d0.id, type: 'grant.consumed', meta: { kind: b.kind, session_id: sid } });
      return { allowed: true as const, user_id: b.user_id, role: a.role as 'owner' | 'operator', cols: s.cols as number, rows: s.rows as number, cwd: (s.cwd as string | null) ?? null, policy: pol };
    });
  } });

  defineRoute(app, deps, { op: 'hostReportSessionEvent', method: 'POST', url: '/api/v1/host/terminal-sessions/:sessionId/events', auth: 'host', bodyLimit: HOST_BODY_LIMIT, handler: async (c) => {
    const b = parse(SessionEventRequest, c.body); const d0 = dev(c); const sid = c.params.sessionId!;
    await tx(db, async (q) => {
      const s = (await q.query('SELECT * FROM terminal_sessions WHERE id=$1 AND device_id=$2 FOR UPDATE', [sid, d0.id])).rows[0];
      if (!s) throw new AppError('not_found', 'Session not found');
      if (['terminated', 'failed', 'lost'].includes(s.status as string)) return; // final states are not resurrected by late reports
      const terminating = s.status === 'terminating';
      const meta = { session_id: sid };
      switch (b.type) {
        case 'started':
        case 'attached':
          await q.query(`UPDATE terminal_sessions SET status=CASE WHEN status='terminating' THEN status ELSE 'active' END, detached_at=NULL, last_activity_at=$2, cols=COALESCE($3,cols), rows=COALESCE($4,rows), missing_count=0 WHERE id=$1`, [sid, c.now, b.cols ?? null, b.rows ?? null]);
          await audit(q, c.now, { actor: s.initiating_user_id as string, device: d0.id, type: b.type === 'started' ? 'session.started' : 'session.attached', meta });
          break;
        case 'detached':
          await q.query(`UPDATE terminal_sessions SET status=CASE WHEN status='terminating' THEN status ELSE 'detached' END, detached_at=$2 WHERE id=$1`, [sid, c.now]);
          await audit(q, c.now, { actor: s.initiating_user_id as string, device: d0.id, type: 'session.detached', meta });
          break;
        case 'terminated':
          await q.query(`UPDATE terminal_sessions SET status='terminated', end_reason=$2, exit_code=$3, ended_at=$4 WHERE id=$1`, [sid, b.reason ?? (terminating ? 'terminated' : 'exited'), b.exit_code ?? null, c.now]);
          await q.query(`UPDATE terminal_grants SET revoked_at=$2 WHERE session_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, [sid, c.now]);
          await audit(q, c.now, { actor: s.initiating_user_id as string, device: d0.id, type: 'session.terminated', meta: { ...meta, reason: b.reason ?? null } });
          break;
        case 'lost':
          await q.query(`UPDATE terminal_sessions SET status='lost', end_reason='lost', ended_at=$2 WHERE id=$1`, [sid, c.now]);
          await audit(q, c.now, { actor: s.initiating_user_id as string, device: d0.id, type: 'session.lost', meta });
          break;
        case 'failed':
          await q.query(`UPDATE terminal_sessions SET status='failed', end_reason='failed', ended_at=$2 WHERE id=$1`, [sid, c.now]);
          await audit(q, c.now, { actor: s.initiating_user_id as string, device: d0.id, type: 'session.failed', outcome: 'failure', meta: { ...meta, reason: b.reason ?? null } });
          break;
        case 'activity':
          await q.query('UPDATE terminal_sessions SET last_activity_at=$2 WHERE id=$1', [sid, c.now]);
          break;
      }
    });
    c.reply.code(204);
  } });
}
export { iso };
