import type { Deps } from './ctx.js';
import { tx } from './db.js';
import { audit, cutOffUser } from './services.js';

const START_TIMEOUT_S = 120;

/** One sweep pass. Safe to run concurrently on several instances (guarded by an advisory lock). */
export async function runSweeps(deps: Deps): Promise<{ offline: number; startTimeouts: number; sharesExpired: number }> {
  const now = deps.clock.now();
  const ago = (s: number) => new Date(now.getTime() - s * 1000);
  return tx(deps.db, async (q) => {
    const lock = await q.query(`SELECT pg_try_advisory_xact_lock(hashtextextended('sweeper',0)) AS ok`);
    if (!lock.rows[0].ok) return { offline: 0, startTimeouts: 0, sharesExpired: 0 };

    const off = await q.query(`UPDATE devices SET status='offline', updated_at=$2 WHERE status='online' AND last_seen_at < $1`, [ago(deps.cfg.offlineAfterS), now]);

    const st = await q.query(
      `UPDATE terminal_sessions SET status='failed', end_reason='failed', ended_at=$2 WHERE status='starting' AND created_at < $1 RETURNING id, device_id, initiating_user_id`,
      [ago(START_TIMEOUT_S), now]);
    for (const s of st.rows) {
      await q.query(`UPDATE terminal_grants SET revoked_at=$2 WHERE session_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, [s.id, now]);
      await audit(q, now, { actor: s.initiating_user_id as string, device: s.device_id as string, type: 'session.failed', outcome: 'failure', meta: { session_id: s.id, reason: 'start_timeout' } });
    }

    const sh = await q.query(
      `WITH old AS (SELECT id, status FROM device_shares WHERE status IN ('pending','active') AND expires_at IS NOT NULL AND expires_at <= $1 FOR UPDATE)
       UPDATE device_shares s SET status='expired' FROM old WHERE s.id=old.id RETURNING s.device_id, s.invited_user_id, old.status AS was`, [now]);
    for (const s of sh.rows) {
      if (s.was === 'active') await cutOffUser(q, now, s.device_id as string, s.invited_user_id as string, 'share_expired');
      await audit(q, now, { subject: s.invited_user_id as string, device: s.device_id as string, type: 'share.revoked', meta: { reason: 'expired' } });
    }

    await q.query('DELETE FROM device_request_nonces WHERE expires_at < $1', [now]);
    await q.query('DELETE FROM rate_limits WHERE window_start < $1', [Math.floor(now.getTime() / 1000) - 86400]);
    await q.query('DELETE FROM idempotency_keys WHERE created_at < $1', [ago(86400)]);
    await q.query('DELETE FROM email_tokens WHERE expires_at < $1', [ago(7 * 86400)]);
    await q.query('DELETE FROM user_sessions WHERE expires_at < $1 OR (revoked_at IS NOT NULL AND revoked_at < $1)', [ago(7 * 86400)]);
    await q.query(
      `DELETE FROM devices d WHERE d.status='pending' AND NOT EXISTS (SELECT 1 FROM device_pairing_codes pc WHERE pc.device_id=d.id AND pc.superseded_at IS NULL AND pc.consumed_at IS NULL AND pc.expires_at > $1)`,
      [ago(3600)]);
    return { offline: off.rowCount ?? 0, startTimeouts: st.rowCount ?? 0, sharesExpired: sh.rowCount ?? 0 };
  });
}

export function startSweeper(deps: Deps, log: { error: (o: object, m: string) => void }): () => void {
  let running = false;
  const t = setInterval(() => {
    if (running) return;
    running = true;
    runSweeps(deps).catch((err: Error) => log.error({ err: { message: err.message } }, 'sweeper failed')).finally(() => { running = false; });
  }, deps.cfg.sweeperIntervalS * 1000);
  t.unref();
  return () => clearInterval(t);
}
