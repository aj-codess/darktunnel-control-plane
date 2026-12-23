import { AppError } from './errors.js';
import type { Deps, DeviceRow } from "./ctx.js";
import type { Queryable } from './db.js';
import { b64u, newId } from './crypto.js';

export const LIVE = ['starting', 'active', 'detached'] as const;
export const LIVEISH = ['starting', 'active', 'detached', 'terminating'] as const;

export const iso = (d: Date | null | undefined): string | null => (d ? d.toISOString() : null);

// ---------------- rate limiting (Postgres-backed fixed windows; safe across instances) ----------------
export async function rateHit(deps: Deps, q: Queryable, key: string, limit: number, windowS: number, scope: 'rate' | 'quota' = 'rate'): Promise<void> {
  const nowS = Math.floor(deps.clock.now().getTime() / 1000);
  const start = Math.floor(nowS / windowS) * windowS;
  const max = limit * deps.cfg.rateLimitScale;
  const r = await q.query(
    `INSERT INTO rate_limits(key, window_start, count) VALUES ($1,$2,1)
     ON CONFLICT (key, window_start) DO UPDATE SET count = rate_limits.count + 1 RETURNING count`, [key, start]);
  if ((r.rows[0].count as number) > max) {
    const retry = Math.max(1, start + windowS - nowS);
    throw new AppError('rate_limited', 'Too many requests; slow down', undefined, { 'retry-after': String(retry) });
  }
  void scope;
}
export async function failCount(deps: Deps, q: Queryable, key: string, windowS: number): Promise<{ count: number; retry: number }> {
  const nowS = Math.floor(deps.clock.now().getTime() / 1000);
  const start = Math.floor(nowS / windowS) * windowS;
  const r = await q.query('SELECT count FROM rate_limits WHERE key=$1 AND window_start=$2', [key, start]);
  return { count: (r.rows[0]?.count as number) ?? 0, retry: Math.max(1, start + windowS - nowS) };
}
export const failReset = (q: Queryable, key: string) => q.query('DELETE FROM rate_limits WHERE key=$1', [key]);

// ---------------- audit ----------------
const UNSAFE_META = /(pass|token|secret|grant|pairing|cookie|signature|private|jwt|nonce)/i;
export interface AuditInput {
  actor?: string | null; subject?: string | null; device?: string | null;
  /** Device id the caller probed without access: attached to the audit row only if such a device really exists. */
  deviceProbe?: string;
  type: string; outcome?: 'success' | 'failure' | 'denied'; meta?: Record<string, unknown>;
}
export async function audit(q: Queryable, now: Date, e: AuditInput): Promise<void> {
  const meta: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(e.meta ?? {})) {
    if (UNSAFE_META.test(k)) continue;
    meta[k] = v;
  }
  let device = e.device ?? null;
  if (!device && e.deviceProbe) {
    device = ((await q.query(`SELECT id FROM devices WHERE id=$1 AND status <> 'pending'`, [e.deviceProbe])).rows[0]?.id as string | undefined) ?? null;
  }
  await q.query(
    `INSERT INTO audit_events(id, actor_user_id, subject_user_id, device_id, event_type, outcome, safe_metadata, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [newId(), e.actor ?? null, e.subject ?? e.actor ?? null, device, e.type, e.outcome ?? 'success', JSON.stringify(meta), now]);
}

// ---------------- device access ----------------
export interface AccessRow extends DeviceRow { role: 'owner' | 'operator' | 'viewer'; share_id: string | null }
export async function getAccess(q: Queryable, userId: string, deviceId: string, now: Date): Promise<AccessRow | null> {
  const r = await q.query(
    `SELECT d.*, CASE WHEN d.owner_user_id = $1 THEN 'owner' ELSE s.role END AS role, s.id AS share_id
       FROM devices d
       LEFT JOIN device_shares s ON s.device_id = d.id AND s.invited_user_id = $1 AND s.status = 'active'
                                AND (s.expires_at IS NULL OR s.expires_at > $3)
      WHERE d.id = $2 AND d.status <> 'pending'
        AND (d.owner_user_id = $1 OR (s.id IS NOT NULL AND d.status <> 'revoked'))`,
    [userId, deviceId, now]);
  return (r.rows[0] as AccessRow | undefined) ?? null;
}

// ---------------- policy ----------------
export const DEFAULT_POLICY = {
  max_sessions_per_user: 10, max_sessions_per_device: 20, idle_timeout_s: 1800, max_session_s: 43200,
  detach_grace_s: 300, offline_reconnect_grace_s: 300,
};
export const policyOf = (d: Pick<DeviceRow, 'policy_json' | 'policy_version'>) => ({
  version: d.policy_version, ...DEFAULT_POLICY, ...d.policy_json,
});

// ---------------- control events / revocation ----------------
export async function emitEvent(q: Queryable, now: Date, deviceId: string, type: string, data: Record<string, string>): Promise<void> {
  await q.query('INSERT INTO device_control_events(device_id, type, data, created_at) VALUES ($1,$2,$3,$4)', [deviceId, type, JSON.stringify(data), now]);
}

/** Terminate the live sessions a user has on a device and revoke their unused grants. */
export async function cutOffUser(q: Queryable, now: Date, deviceId: string, userId: string, reason: string): Promise<number> {
  await q.query(`UPDATE terminal_grants SET revoked_at=$3 WHERE device_id=$1 AND user_id=$2 AND consumed_at IS NULL AND revoked_at IS NULL`, [deviceId, userId, now]);
  // Sessions the host never saw: end immediately. Others: ask the host to terminate.
  await q.query(
    `UPDATE terminal_sessions SET status='terminated', end_reason='revoked', ended_at=$3
      WHERE device_id=$1 AND initiating_user_id=$2 AND status='starting'`, [deviceId, userId, now]);
  const live = await q.query(
    `UPDATE terminal_sessions SET status='terminating' WHERE device_id=$1 AND initiating_user_id=$2 AND status IN ('active','detached') RETURNING id`,
    [deviceId, userId]);
  await emitEvent(q, now, deviceId, 'grants.revoke_user', { user_id: userId, reason });
  for (const row of live.rows) await emitEvent(q, now, deviceId, 'session.terminate', { session_id: row.id as string, reason });
  return live.rowCount ?? 0;
}

// ---------------- cursors ----------------
export const encodeCursor = (o: Record<string, string>): string => b64u(Buffer.from(JSON.stringify(o)));
export function decodeCursor(s: string | undefined): { t: string; id: string } | null {
  if (!s) return null;
  try {
    const o = JSON.parse(Buffer.from(s, 'base64url').toString('utf8')) as { t?: unknown; id?: unknown };
    if (typeof o.t === 'string' && typeof o.id === 'string' && !Number.isNaN(Date.parse(o.t)) && /^[0-9a-f-]{36}$/.test(o.id)) return { t: o.t, id: o.id };
  } catch { /* fallthrough */ }
  throw new AppError('validation_failed', 'Invalid cursor', { fields: { cursor: 'invalid' } });
}
export function pageOf<T extends { created_at: Date; id: string }>(rows: T[], limit: number): { items: T[]; next_cursor: string | null } {
  const items = rows.slice(0, limit);
  const last = items[items.length - 1];
  return { items, next_cursor: rows.length > limit && last ? encodeCursor({ t: last.created_at.toISOString(), id: last.id }) : null };
}

// ---------------- pairing codes ----------------
export function normalizePairingCode(input: string): string | null {
  const n = input.toUpperCase().replace(/[-\s]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  return /^[0-9A-HJKMNP-TV-Z]{10}$/.test(n) ? n : null;
}

// ---------------- idempotency ----------------
export async function withIdempotency<T extends object>(
  deps: Deps, q: Queryable & { query: Queryable['query'] }, userId: string, endpoint: string, key: string | undefined,
  requestHash: string, run: () => Promise<{ status: number; body: T }>,
): Promise<{ status: number; body: T }> {
  if (!key) return run();
  await q.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [`idem:${userId}:${endpoint}:${key}`]);
  const found = await q.query('SELECT request_hash, response_status, response_body, created_at FROM idempotency_keys WHERE user_id=$1 AND endpoint=$2 AND key=$3', [userId, endpoint, key]);
  const row = found.rows[0];
  const now = deps.clock.now();
  if (row && now.getTime() - (row.created_at as Date).getTime() < 24 * 3600 * 1000) {
    if (row.request_hash !== requestHash) throw new AppError('idempotency_conflict', 'Idempotency-Key reused with a different request');
    return { status: row.response_status as number, body: row.response_body as T };
  }
  const res = await run();
  await q.query(
    `INSERT INTO idempotency_keys(user_id, endpoint, key, request_hash, response_status, response_body, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7)
     ON CONFLICT (user_id, endpoint, key) DO UPDATE SET request_hash=EXCLUDED.request_hash, response_status=EXCLUDED.response_status, response_body=EXCLUDED.response_body, created_at=EXCLUDED.created_at`,
    [userId, endpoint, key, requestHash, res.status, JSON.stringify(res.body), now]);
  return res;
}
