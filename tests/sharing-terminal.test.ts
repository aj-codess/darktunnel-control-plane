import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp, type TestCtx } from './helpers/app.js';
import { Api, type Session } from './helpers/client.js';
import { SimulatedHost } from './helpers/simulated-host.js';
import { verifyGrant, trustedKeys } from './helpers/jwt.js';
import { runSweeps } from '../src/jobs.js';

let t: TestCtx; let api: Api;
beforeAll(async () => { t = await createTestApp(); api = new Api(t); });
afterAll(async () => { await t.close(); });

interface Fx { owner: Session; op: Session; viewer: Session; stranger: Session; host: SimulatedHost; id: string; opShare: string; viewShare: string }
async function fixture(): Promise<Fx> {
  const [owner, op, viewer, stranger] = [await api.user(), await api.user(), await api.user(), await api.user()] as [Session, Session, Session, Session];
  const host = new SimulatedHost(t); const id = await host.enrollAndOnline(api, owner);
  await api.reauth(owner);
  const invite = async (u: Session, role: 'operator' | 'viewer') => {
    const sh = await api.ok('createShare', { params: { deviceId: id }, body: { email: u.email, role }, s: owner }, 201);
    await api.ok('acceptShare', { params: { shareId: sh.id }, s: u }, 200);
    return sh.id as string;
  };
  return { owner, op, viewer, stranger, host, id, opShare: await invite(op, 'operator'), viewShare: await invite(viewer, 'viewer') };
}
const grant = (f: Fx, s: Session, body: Record<string, unknown> = {}) =>
  api.call('createTerminalGrant', { params: { deviceId: f.id }, body: { cols: 80, rows: 24, ...body }, s });
const mk = async (f: Fx, s: Session, body: Record<string, unknown> = {}) => (await api.ok('createTerminalGrant', { params: { deviceId: f.id }, body: { cols: 80, rows: 24, ...body }, s }, 201));
const startSession = async (f: Fx, s: Session) => {
  const g = await mk(f, s); const { claims } = await verifyGrant(api, g.grant, f.id, t.clock.now());
  expect((await f.host.authorize(g.session.id, claims.jti, 'initial', s.userId)).status).toBe(200);
  expect((await f.host.report(g.session.id, 'started')).status).toBe(204);
  return { g, claims };
};

describe('sharing and roles', () => {
  it('invites, accepts, enforces owner-only management and role-filtered device views', async () => {
    const f = await fixture();
    await api.reauth(f.owner);
    await api.err('createShare', 404, 'user_not_found', { params: { deviceId: f.id }, body: { email: 'nobody@example.test', role: 'viewer' }, s: f.owner });
    await api.err('createShare', 409, 'already_shared', { params: { deviceId: f.id }, body: { email: f.op.email, role: 'viewer' }, s: f.owner });
    await api.err('createShare', 409, 'conflict', { params: { deviceId: f.id }, body: { email: f.owner.email, role: 'viewer' }, s: f.owner });

    const opDev = await api.ok('getDevice', { params: { deviceId: f.id }, s: f.op });
    expect(opDev).toMatchObject({ role: 'operator', policy: null, fingerprint: null }); expect(opDev.endpoint).not.toBeNull();
    const vDev = await api.ok('getDevice', { params: { deviceId: f.id }, s: f.viewer });
    expect(vDev).toMatchObject({ role: 'viewer', endpoint: null, policy: null, fingerprint: null });
    expect((await api.ok('listDevices', { s: f.op })).items.map((d: { id: string }) => d.id)).toEqual([f.id]);

    const list = await api.ok('listShares', { params: { deviceId: f.id }, s: f.owner });
    expect(list.items).toHaveLength(2); expect(list.items.find((x: { id: string }) => x.id === f.opShare).invited_user.email).toBe(f.op.email);

    await api.reauth(f.op);
    for (const [op, o] of [
      ['listShares', {}], ['createShare', { body: { email: f.stranger.email, role: 'viewer' } }], ['revokeDevice', {}],
      ['updateDevice', { body: { name: 'pwn' } }], ['listDeviceAuditEvents', {}], ['revokeShare', { params: { shareId: f.viewShare } }],
    ] as const) {
      await api.err(op, 403, 'forbidden', { params: { deviceId: f.id, ...(o as { params?: object }).params }, body: (o as { body?: unknown }).body, s: f.op });
    }
  });

  it('declines, rejects double accept, and expires invitations', async () => {
    const f = await fixture(); const u = await api.user();
    await api.reauth(f.owner);
    const s1 = await api.ok('createShare', { params: { deviceId: f.id }, body: { email: u.email, role: 'operator' }, s: f.owner }, 201);
    expect((await api.ok('listMyInvitations', { s: u })).items[0]).toMatchObject({ share_id: s1.id, role: 'operator' });
    await api.err('acceptShare', 404, 'not_found', { params: { shareId: s1.id }, s: f.stranger });
    await api.err('declineShare', 404, 'not_found', { params: { shareId: s1.id }, s: f.stranger });
    await api.ok('declineShare', { params: { shareId: s1.id }, s: u }, 204);
    await api.err('acceptShare', 409, 'conflict', { params: { shareId: s1.id }, s: u });
    await api.err('getDevice', 404, 'not_found', { params: { deviceId: f.id }, s: u });
    const exp = new Date(t.clock.t + 10 * 60_000).toISOString();
    const s2 = await api.ok('createShare', { params: { deviceId: f.id }, body: { email: u.email, role: 'viewer', expires_at: exp }, s: f.owner }, 201);
    t.clock.advanceS(11 * 60);
    await api.err('acceptShare', 410, 'token_expired', { params: { shareId: s2.id }, s: u });
    expect((await api.ok('listShares', { params: { deviceId: f.id }, s: f.owner })).items.find((x: { id: string }) => x.id === s2.id).status).toBe('expired');
    await api.reauth(f.owner);
    await api.err('createShare', 400, 'validation_failed', { params: { deviceId: f.id }, body: { email: u.email, role: 'viewer', expires_at: new Date(t.clock.t - 1000).toISOString() }, s: f.owner });
  });

  it('share expiry cuts access and live sessions via the sweeper', async () => {
    const f = await fixture(); const u = await api.user();
    await api.reauth(f.owner);
    const exp = new Date(t.clock.t + 5 * 60_000).toISOString();
    const sh = await api.ok('createShare', { params: { deviceId: f.id }, body: { email: u.email, role: 'operator', expires_at: exp }, s: f.owner }, 201);
    await api.ok('acceptShare', { params: { shareId: sh.id }, s: u }, 200);
    const { g } = await startSession(f, u);
    t.clock.advanceS(6 * 60); await f.host.heartbeat({ live_session_ids: [g.session.id] });
    await api.err('getDevice', 404, 'not_found', { params: { deviceId: f.id }, s: u });
    const r = await runSweeps(t.app.deps); expect(r.sharesExpired).toBeGreaterThanOrEqual(1);
    const hb = await f.host.heartbeat({ live_session_ids: [g.session.id] });
    expect(hb.body.events.map((e: { type: string }) => e.type)).toEqual(expect.arrayContaining(['grants.revoke_user', 'session.terminate']));
    expect((await t.db.query('SELECT status FROM terminal_sessions WHERE id=$1', [g.session.id])).rows[0].status).toBe('terminating');
  });
});

describe('terminal grants', () => {
  it('issues short-lived device-bound Ed25519 grants verified by an independent verifier; authorize consumes once', async () => {
    const f = await fixture();
    const g = await mk(f, f.op, { cwd: '/home/dtterm', label: 'build', cols: 120, rows: 40 });
    expect(g.session).toMatchObject({ status: 'starting', label: 'build', cols: 120, rows: 40, device_id: f.id });
    expect(g.connection).toMatchObject({ subprotocol: 'dt.terminal.v1', dev_only: true }); expect(g.connection.url).toMatch(/^wss:\/\/.*\/v1\/terminal$/);
    const { claims, header } = await verifyGrant(api, g.grant, f.id, t.clock.now());
    expect(header).toMatchObject({ alg: 'EdDSA', typ: 'dt-grant+jwt' });
    expect(claims).toMatchObject({ iss: t.cfg.issuer, aud: `dt-host:${f.id}`, sub: f.op.userId, user_id: f.op.userId, device_id: f.id, session_id: g.session.id, kind: 'initial', cap: ['terminal.rw'], role: 'operator', cols: 120, rows: 40, cwd: '/home/dtterm', pv: 1 });
    expect(claims.exp - claims.iat).toBe(90); expect(claims.nbf).toBe(claims.iat); expect(claims.jti).toMatch(/^[A-Za-z0-9_-]{16,64}$/);
    expect(new Date(g.expires_at).getTime() / 1000).toBe(claims.exp);
    // wrong audience / expired are rejected by the independent verifier
    await expect(verifyGrant(api, g.grant, '11111111-1111-4111-8111-111111111111', t.clock.now())).rejects.toThrow();
    await expect(verifyGrant(api, g.grant, f.id, new Date(t.clock.t + 200_000))).rejects.toThrow();

    // authorize binds user + session + kind; a different user id cannot consume it
    expect((await f.host.authorize(g.session.id, claims.jti, 'initial', f.owner.userId)).body.error).toMatchObject({ code: 'grant_denied', details: { reason: 'wrong_session' } });
    expect((await f.host.authorize(g.session.id, claims.jti, 'reconnect', f.op.userId)).body.error.details.reason).toBe('wrong_session');
    const ok = await f.host.authorize(g.session.id, claims.jti, 'initial', f.op.userId);
    expect(ok.status).toBe(200); expect(ok.body).toMatchObject({ allowed: true, user_id: f.op.userId, role: 'operator', cols: 120, rows: 40, cwd: '/home/dtterm' });
    expect(ok.body.policy.version).toBe(1);
    const again = await f.host.authorize(g.session.id, claims.jti, 'initial', f.op.userId);
    expect(again.status).toBe(409); expect(again.body.error.code).toBe('grant_already_consumed');
    // grants are stored only as ids, never as content
    const row = (await t.db.query('SELECT * FROM terminal_grants WHERE jti=$1', [claims.jti])).rows[0];
    expect(Object.keys(row).sort()).toEqual(['consumed_at', 'device_id', 'expires_at', 'issued_at', 'jti', 'kind', 'revoked_at', 'session_id', 'user_id']);
  });

  it('denies viewers, strangers and invalid devices; authorize refuses expired grants and foreign hosts', async () => {
    const f = await fixture();
    expect((await grant(f, f.viewer)).status).toBe(403);
    expect((await grant(f, f.stranger)).status).toBe(404);
    await api.err('createTerminalGrant', 400, 'validation_failed', { params: { deviceId: f.id }, body: { cols: 80, rows: 24, shell: '/bin/sh' }, s: f.op, skipValidation: true });
    await api.err('createTerminalGrant', 400, 'validation_failed', { params: { deviceId: f.id }, body: { cols: 0, rows: 24 }, s: f.op, skipValidation: true });
    const denied = await t.db.query(`SELECT actor_user_id, outcome FROM audit_events WHERE event_type='grant.denied' AND device_id=$1`, [f.id]);
    expect(denied.rows.some((r) => r.actor_user_id === f.viewer.userId && r.outcome === 'denied')).toBe(true);

    const g = await mk(f, f.op); const { claims } = await verifyGrant(api, g.grant, f.id, t.clock.now());
    const other = new SimulatedHost(t); const other2 = await api.user(); await other.enrollAndOnline(api, other2);
    expect((await other.authorize(g.session.id, claims.jti, 'initial', f.op.userId)).status).toBe(404);
    t.clock.advanceS(90 + 11); await f.host.heartbeat();
    const late = await f.host.authorize(g.session.id, claims.jti, 'initial', f.op.userId);
    expect(late.status).toBe(422); expect(late.body.error.details.reason).toBe('expired');
  });

  it('requires an online device with a published endpoint; honours host remote_access=disabled', async () => {
    const f = await fixture();
    t.clock.advanceS(100);
    await api.err('createTerminalGrant', 409, 'device_offline', { params: { deviceId: f.id }, body: { cols: 80, rows: 24 }, s: f.op });
    await f.host.heartbeat({ health: { control: 'ok', tunnel: 'disabled', gateway: 'down', remote_access: 'disabled' } });
    await api.err('createTerminalGrant', 409, 'endpoint_unavailable', { params: { deviceId: f.id }, body: { cols: 80, rows: 24 }, s: f.op });
    await f.host.heartbeat();
    expect((await grant(f, f.op)).status).toBe(201);
    const o = await api.user(); const h2 = new SimulatedHost(t); await h2.register();
    await api.ok('claimDevice', { body: { pairing_code: h2.code, name: 'noep' }, s: o }, 201); await h2.pollUntilEnrolled(); await h2.heartbeat();
    await api.err('createTerminalGrant', 409, 'endpoint_unavailable', { params: { deviceId: h2.deviceId }, body: { cols: 80, rows: 24 }, s: o });
  });

  it('enforces per-user and per-device quotas (429 quota_exceeded with scope)', async () => {
    const f = await fixture();
    await api.ok('updateDevice', { params: { deviceId: f.id }, body: { policy: { max_sessions_per_user: 2, max_sessions_per_device: 3 } }, s: f.owner });
    await f.host.heartbeat();
    await mk(f, f.op); await mk(f, f.op);
    const u = await api.err('createTerminalGrant', 429, 'quota_exceeded', { params: { deviceId: f.id }, body: { cols: 80, rows: 24 }, s: f.op });
    expect(u.body.error.details).toEqual({ scope: 'user' });
    await mk(f, f.owner);
    const d = await api.err('createTerminalGrant', 429, 'quota_exceeded', { params: { deviceId: f.id }, body: { cols: 80, rows: 24 }, s: f.owner });
    expect(d.body.error.details).toEqual({ scope: 'device' });
  });

  it('reconnect grants: initiator only, live sessions only, one outstanding grant, single use', async () => {
    const f = await fixture();
    const { g } = await startSession(f, f.op);
    await api.err('createReconnectGrant', 404, 'not_found', { params: { sessionId: g.session.id }, s: f.owner });
    await api.err('createReconnectGrant', 404, 'not_found', { params: { sessionId: g.session.id }, s: f.stranger });
    expect((await f.host.report(g.session.id, 'detached')).status).toBe(204);
    const r1 = await api.ok('createReconnectGrant', { params: { sessionId: g.session.id }, s: f.op }, 201);
    const r2 = await api.ok('createReconnectGrant', { params: { sessionId: g.session.id }, s: f.op }, 201);
    const c1 = (await verifyGrant(api, r1.grant, f.id, t.clock.now())).claims; const c2 = (await verifyGrant(api, r2.grant, f.id, t.clock.now())).claims;
    expect(c2).toMatchObject({ kind: 'reconnect', session_id: g.session.id, user_id: f.op.userId });
    expect((await f.host.authorize(g.session.id, c1.jti, 'reconnect', f.op.userId)).body.error.details.reason).toBe('revoked');
    expect((await f.host.authorize(g.session.id, c2.jti, 'reconnect', f.op.userId)).status).toBe(200);
    expect((await f.host.authorize(g.session.id, c2.jti, 'reconnect', f.op.userId)).status).toBe(409);
    expect((await f.host.report(g.session.id, 'terminated', { reason: 'exited', exit_code: 0 })).status).toBe(204);
    await api.err('createReconnectGrant', 409, 'session_not_active', { params: { sessionId: g.session.id }, s: f.op });
    const s = (await api.ok('listMyTerminalSessions', { s: f.op, query: { scope: 'all' } })).items.find((x: { id: string }) => x.id === g.session.id);
    expect(s).toMatchObject({ status: 'terminated', end_reason: 'exited', exit_code: 0 });
    // a viewer who somehow holds a session id still cannot reconnect
    await api.err('createReconnectGrant', 404, 'not_found', { params: { sessionId: g.session.id }, s: f.viewer });
  });
});

describe('session lifecycle, termination and revocation', () => {
  it('tracks host-reported lifecycle metadata; lists respect roles; terminate asks the host and only touches that session', async () => {
    const f = await fixture();
    const a = await startSession(f, f.op); const b = await startSession(f, f.op); const own = await startSession(f, f.owner);
    expect((await api.ok('listDeviceTerminalSessions', { params: { deviceId: f.id }, s: f.owner })).items).toHaveLength(3);
    expect((await api.ok('listDeviceTerminalSessions', { params: { deviceId: f.id }, s: f.op })).items).toHaveLength(2);
    await api.err('listDeviceTerminalSessions', 403, 'forbidden', { params: { deviceId: f.id }, s: f.viewer });
    await api.err('listDeviceTerminalSessions', 404, 'not_found', { params: { deviceId: f.id }, s: f.stranger });
    expect((await api.ok('listDeviceTerminalSessions', { params: { deviceId: f.id }, s: f.owner, query: { status: 'active' } })).items).toHaveLength(3);
    expect((await api.ok('listMyTerminalSessions', { s: f.op })).items).toHaveLength(2);

    await api.err('terminateTerminalSession', 404, 'not_found', { params: { sessionId: own.g.session.id }, s: f.op });   // operator cannot see owner's
    await api.err('terminateTerminalSession', 403, 'forbidden', { params: { sessionId: a.g.session.id }, s: f.viewer });
    await api.err('terminateTerminalSession', 404, 'not_found', { params: { sessionId: a.g.session.id }, s: f.stranger });
    const term = await api.ok('terminateTerminalSession', { params: { sessionId: a.g.session.id }, s: f.op }, 202);
    expect(term.status).toBe('terminating');
    await api.ok('terminateTerminalSession', { params: { sessionId: a.g.session.id }, s: f.op }, 202); // idempotent while terminating
    const hb = await f.host.heartbeat({ live_session_ids: [a.g.session.id, b.g.session.id, own.g.session.id] });
    expect(hb.body.next_heartbeat_in_s).toBe(5);
    expect(hb.body.events).toEqual([expect.objectContaining({ type: 'session.terminate', data: { session_id: a.g.session.id, reason: 'user_requested' } })]);
    const evId = hb.body.events[0].id;
    expect((await f.host.heartbeat({ ack_event_ids: [evId], live_session_ids: [a.g.session.id, b.g.session.id, own.g.session.id] })).body.events).toEqual([]);
    expect((await f.host.report(a.g.session.id, 'terminated', { reason: 'terminated' })).status).toBe(204);
    // owner terminates collaborator's session; the others are untouched
    await api.ok('terminateTerminalSession', { params: { sessionId: b.g.session.id }, s: f.owner }, 202);
    const st = async (id: string) => (await t.db.query('SELECT status FROM terminal_sessions WHERE id=$1', [id])).rows[0].status;
    expect([await st(a.g.session.id), await st(b.g.session.id), await st(own.g.session.id)]).toEqual(['terminated', 'terminating', 'active']);
    await api.err('terminateTerminalSession', 409, 'session_not_active', { params: { sessionId: a.g.session.id }, s: f.op });
    // late host reports cannot resurrect finished sessions
    await f.host.report(a.g.session.id, 'attached'); expect(await st(a.g.session.id)).toBe('terminated');
    // another device's host cannot report on these sessions
    const other = new SimulatedHost(t); await other.enrollAndOnline(api, await api.user());
    expect((await other.report(b.g.session.id, 'terminated')).status).toBe(404);
  });

  it('revoking a share terminates that user\'s live sessions, revokes unused grants and blocks new access', async () => {
    const f = await fixture();
    const live = await startSession(f, f.op);
    const unused = await mk(f, f.op); const unusedClaims = (await verifyGrant(api, unused.grant, f.id, t.clock.now())).claims;
    const ownerSess = await startSession(f, f.owner);
    await api.reauth(f.owner);
    await api.err('revokeShare', 404, 'not_found', { params: { deviceId: f.id, shareId: '11111111-1111-4111-8111-111111111111' }, s: f.owner });
    await api.ok('revokeShare', { params: { deviceId: f.id, shareId: f.opShare }, s: f.owner }, 204);
    await api.ok('revokeShare', { params: { deviceId: f.id, shareId: f.opShare }, s: f.owner }, 204); // idempotent
    await api.err('getDevice', 404, 'not_found', { params: { deviceId: f.id }, s: f.op });
    expect((await grant(f, f.op)).status).toBe(404);
    await api.err('createReconnectGrant', 404, 'not_found', { params: { sessionId: live.g.session.id }, s: f.op });
    expect((await f.host.authorize(unused.session.id, unusedClaims.jti, 'initial', f.op.userId)).body.error.details.reason).toBe('revoked');
    const hb = await f.host.heartbeat();
    expect(hb.body.events.map((e: { type: string; data: object }) => [e.type, e.data])).toEqual(expect.arrayContaining([
      ['grants.revoke_user', { user_id: f.op.userId, reason: 'share_revoked' }], ['session.terminate', { session_id: live.g.session.id, reason: 'share_revoked' }],
    ]));
    const st = async (id: string) => (await t.db.query('SELECT status, end_reason FROM terminal_sessions WHERE id=$1', [id])).rows[0];
    expect((await st(live.g.session.id)).status).toBe('terminating');
    expect((await st(unused.session.id))).toMatchObject({ status: 'terminated', end_reason: 'revoked' });
    expect((await st(ownerSess.g.session.id)).status).toBe('active');
    // even a still-valid reconnect-style authorize for the revoked user is refused live (no grant revocation needed)
    const rg = await t.db.query(`INSERT INTO terminal_grants(jti, session_id, device_id, user_id, kind, issued_at, expires_at) VALUES ('forged-jti-forged-jti-0001',$1,$2,$3,'reconnect',$4,$5) RETURNING jti`,
      [live.g.session.id, f.id, f.op.userId, t.clock.now(), new Date(t.clock.t + 60_000)]);
    expect((await f.host.authorize(live.g.session.id, rg.rows[0].jti, 'reconnect', f.op.userId)).body.error.details.reason).toBe('revoked');
    const aud = await t.db.query(`SELECT event_type FROM audit_events WHERE device_id=$1`, [f.id]);
    expect(aud.rows.map((r) => r.event_type)).toEqual(expect.arrayContaining(['share.invited', 'share.accepted', 'share.revoked', 'grant.issued', 'grant.consumed', 'grant.denied', 'session.started', 'authz.denied']));
  });

  it('revoking the device terminates live sessions and invalidates outstanding grants', async () => {
    const f = await fixture();
    const live = await startSession(f, f.op); const unused = await mk(f, f.op);
    const c = (await verifyGrant(api, unused.grant, f.id, t.clock.now())).claims;
    await api.reauth(f.owner); await api.ok('revokeDevice', { params: { deviceId: f.id }, s: f.owner });
    await api.err('getDevice', 404, 'not_found', { params: { deviceId: f.id }, s: f.op });
    expect((await api.ok('listDevices', { s: f.op })).items).toHaveLength(0);
    expect((await t.db.query('SELECT status, end_reason FROM terminal_sessions WHERE id = ANY($1)', [[live.g.session.id, unused.session.id]])).rows).toEqual([{ status: 'terminated', end_reason: 'revoked' }, { status: 'terminated', end_reason: 'revoked' }]);
    expect((await f.host.authorize(unused.session.id, c.jti, 'initial', f.op.userId)).body.error.code).toBe('device_revoked');
    expect((await grant(f, f.owner)).status).toBe(409);
  });

  it('reconciles host-reported live sessions: missing twice → lost (terminating → terminated); start timeout → failed', async () => {
    const f = await fixture();
    const a = await startSession(f, f.op); const b = await startSession(f, f.op);
    await api.ok('terminateTerminalSession', { params: { sessionId: b.g.session.id }, s: f.op }, 202);
    t.clock.advanceS(31);
    await f.host.heartbeat({ live_session_ids: [] });
    const st = async (id: string) => (await t.db.query('SELECT status FROM terminal_sessions WHERE id=$1', [id])).rows[0].status;
    expect(await st(a.g.session.id)).toBe('active');
    await f.host.heartbeat({ live_session_ids: [] });
    expect(await st(a.g.session.id)).toBe('lost'); expect(await st(b.g.session.id)).toBe('terminated');
    const evs = await t.db.query(`SELECT event_type FROM audit_events WHERE device_id=$1 AND event_type IN ('session.lost','session.terminated')`, [f.id]);
    expect(evs.rowCount).toBeGreaterThanOrEqual(2);
    // sessions the host never saw
    const never = await mk(f, f.op);
    t.clock.advanceS(121); await f.host.heartbeat();
    const sw = await runSweeps(t.app.deps); expect(sw.startTimeouts).toBeGreaterThanOrEqual(1);
    expect(await st(never.session.id)).toBe('failed');
    const c = (await verifyGrant(api, never.grant, f.id, new Date(t.clock.t - 120_000))).claims;
    expect((await f.host.authorize(never.session.id, c.jti, 'initial', f.op.userId)).status).toBe(422);
  });

  it('stores only metadata: no terminal data columns, and event reports reject extra payload', async () => {
    const f = await fixture(); const s = await startSession(f, f.op);
    const cols = (await t.db.query(`SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='public'`)).rows.map((r) => `${r.table_name}.${r.column_name}`);
    expect(cols.filter((c) => /(output|input|transcript|history|stdout|stdin|keystroke|environ)/i.test(c))).toEqual([]);
    const leak = await f.host.report(s.g.session.id, 'activity', { output: 'secret terminal text' });
    expect(leak.status).toBe(400);
    expect(JSON.stringify((await t.db.query('SELECT metadata_json FROM terminal_sessions WHERE id=$1', [s.g.session.id])).rows)).toBe('[{"metadata_json":{}}]');
    expect((await trustedKeys(api)).size).toBeGreaterThan(0);
  });
});

describe('cross-user isolation matrix (stranger gets 404 everywhere)', () => {
  it('a user with no relationship cannot discover or act on another user\'s resources', async () => {
    const f = await fixture(); const s = await startSession(f, f.op);
    const x = f.stranger; await api.reauth(x);
    const ws = await api.ok('createWorkspace', { body: { name: 'mine' }, s: f.op }, 201);
    const calls: [string, Record<string, unknown>][] = [
      ['getDevice', { params: { deviceId: f.id } }], ['updateDevice', { params: { deviceId: f.id }, body: { name: 'x' } }],
      ['revokeDevice', { params: { deviceId: f.id } }], ['createShare', { params: { deviceId: f.id }, body: { email: x.email, role: 'viewer' } }],
      ['listShares', { params: { deviceId: f.id } }], ['revokeShare', { params: { deviceId: f.id, shareId: f.opShare } }],
      ['createTerminalGrant', { params: { deviceId: f.id }, body: { cols: 80, rows: 24 } }], ['listDeviceTerminalSessions', { params: { deviceId: f.id } }],
      ['listDeviceAuditEvents', { params: { deviceId: f.id } }], ['createReconnectGrant', { params: { sessionId: s.g.session.id } }],
      ['terminateTerminalSession', { params: { sessionId: s.g.session.id } }], ['acceptShare', { params: { shareId: f.opShare } }],
      ['declineShare', { params: { shareId: f.opShare } }], ['getWorkspace', { params: { workspaceId: ws.id } }],
      ['updateWorkspace', { params: { workspaceId: ws.id }, body: { name: 'x' } }], ['deleteWorkspace', { params: { workspaceId: ws.id } }],
      ['revokeLoginSession', { params: { loginSessionId: (await api.ok('getMe', { s: f.op })).login_session_id } }],
    ];
    for (const [op, o] of calls) {
      const r = await api.call(op, { ...o, s: x });
      expect({ op, status: r.status, code: r.body?.error?.code }, `${op}: ${r.raw}`).toEqual({ op, status: 404, code: expect.stringMatching(/^(not_found|user_not_found)$/) });
    }
    expect((await api.ok('listDevices', { s: x })).items).toEqual([]);
    expect((await api.ok('listMyTerminalSessions', { s: x })).items).toEqual([]);
    expect((await api.ok('listWorkspaces', { s: x })).items).toEqual([]);
    expect((await api.ok('listMyInvitations', { s: x })).items).toEqual([]);
    expect((await api.ok('listMyAuditEvents', { s: x })).items.every((e: { actor_user_id: string | null }) => e.actor_user_id === x.userId || e.actor_user_id === null)).toBe(true);
    // the owner's device audit shows the stranger's denied attempts without the stranger needing access
    const denials = await t.db.query(`SELECT 1 FROM audit_events WHERE actor_user_id=$1 AND event_type='authz.denied'`, [x.userId]);
    expect(denials.rowCount).toBeGreaterThan(0);
  });
});
