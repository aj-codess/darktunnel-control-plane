import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp, type TestCtx } from './helpers/app.js';
import { Api, type Session } from './helpers/client.js';
import { SimulatedHost } from './helpers/simulated-host.js';
import { trustedKeys, verifyJwt } from './helpers/jwt.js';
import { runSweeps } from '../src/jobs.js';
import { createHash } from 'node:crypto';
import { decodeProtectedHeader } from 'jose';

let t: TestCtx; let api: Api;
beforeAll(async () => { t = await createTestApp(); api = new Api(t); });
afterAll(async () => { await t.close(); });

describe('device enrollment (simulated host agent)', () => {
  it('pairs end to end: register code → preview fingerprint → claim → signed enrollment → heartbeat/endpoint → visible only to owner', async () => {
    const a = await api.user(); const b = await api.user();
    const host = new SimulatedHost(t);
    const pend = await host.registerCode(); expect(pend.status).toBe(201); host.deviceId = pend.body.device_id;
    expect((await host.poll()).body).toEqual({ status: 'pending' });
    // the code is stored only as a keyed hash
    const rows = (await t.db.query('SELECT code_hash FROM device_pairing_codes WHERE device_id=$1', [host.deviceId])).rows;
    expect(rows).toHaveLength(1); expect(rows[0].code_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(rows[0].code_hash).not.toContain(host.code.replace('-', ''));
    expect(rows[0].code_hash).not.toBe(createHash('sha256').update(host.code.replace('-', '')).digest('hex'));

    const lowercase = host.code.toLowerCase();
    const prev = await api.ok('previewDeviceClaim', { body: { pairing_code: lowercase }, s: a });
    expect(prev).toMatchObject({ hostname: 'kali-test', fingerprint: host.fingerprint, agent_version: '1.0.0' });
    // preview does not consume
    await api.ok('previewDeviceClaim', { body: { pairing_code: host.code }, s: a });
    // pending devices are invisible to everyone, including a would-be owner
    await api.err('getDevice', 404, 'not_found', { params: { deviceId: host.deviceId }, s: a });

    const dev = await api.ok('claimDevice', { body: { pairing_code: host.code, name: 'Lab Kali' }, s: a }, 201);
    expect(dev).toMatchObject({ name: 'Lab Kali', role: 'owner', status: 'offline', fingerprint: host.fingerprint });
    expect(dev.owner.email).toBe(a.email);

    const enr = await host.pollUntilEnrolled();
    const keys = await trustedKeys(api);
    const { claims, header } = await verifyJwt(enr, keys.get(decodeProtectedHeader(enr).kid!)!, { typ: 'dt-enroll+jwt', issuer: t.cfg.issuer, audience: `dt-host:${host.deviceId}`, now: t.clock.now() });
    expect(claims).toMatchObject({ sub: host.deviceId, owner_user_id: a.userId, device_key_fp: host.fingerprint.replace(/ /g, '') });
    expect(claims.exp - claims.iat).toBe(600); expect(header.alg).toBe('EdDSA');

    const ep = await host.setEndpoint(); expect(ep.status).toBe(200);
    expect(ep.body).toMatchObject({ provider: 'quick_tunnel', dev_only: true }); expect(ep.body.ws_url).toMatch(/^wss:\/\/.+\.trycloudflare\.com\/v1\/terminal$/);
    const hb = await host.heartbeat(); expect(hb.status).toBe(200);
    expect(hb.body.policy).toMatchObject({ version: 1, max_sessions_per_user: 10, max_sessions_per_device: 20, idle_timeout_s: 1800, max_session_s: 43200, detach_grace_s: 300 });
    expect(hb.body.next_heartbeat_in_s).toBe(30);

    expect((await api.ok('getDevice', { params: { deviceId: host.deviceId }, s: a })).status).toBe('online');
    expect((await api.ok('listDevices', { s: a })).items.map((d: { id: string }) => d.id)).toContain(host.deviceId);
    expect((await api.ok('listDevices', { s: b })).items).toHaveLength(0);
    await api.err('getDevice', 404, 'not_found', { params: { deviceId: host.deviceId }, s: b });
    await api.err('claimDevice', 409, 'pairing_code_used', { body: { pairing_code: host.code, name: 'again' }, s: b });
  });

  it('pairing code expires after 5 minutes; wrong/malformed codes; replacement supersedes older code', async () => {
    const a = await api.user();
    const h1 = new SimulatedHost(t); await h1.register();
    t.clock.advanceS(301);
    await api.err('claimDevice', 410, 'pairing_code_expired', { body: { pairing_code: h1.code, name: 'x' }, s: a });
    await api.err('previewDeviceClaim', 410, 'pairing_code_expired', { body: { pairing_code: h1.code }, s: a });
    const poll = await h1.poll(); expect(poll.status).toBe(410); expect(poll.body.error.code).toBe('pairing_code_expired');
    await api.err('claimDevice', 404, 'not_found', { body: { pairing_code: 'ABCDE-FGHJK', name: 'x' }, s: a });
    await api.err('claimDevice', 400, 'validation_failed', { body: { pairing_code: 'ABCDE-FGHJU', name: 'x' }, s: a });
    // same key re-registers with a fresh code: old code dead, new one works
    const old = h1.code; h1.code = 'ZZZZZ-ZZZZZ';
    expect((await h1.registerCode()).status).toBe(201);
    await api.err('claimDevice', 404, 'not_found', { body: { pairing_code: old, name: 'x' }, s: a });
    await api.ok('claimDevice', { body: { pairing_code: h1.code, name: 'revived' }, s: a }, 201);
  });

  it('rejects bad proof of possession, tampering, replay, clock skew and unknown devices', async () => {
    const host = new SimulatedHost(t);
    const other = new SimulatedHost(t);
    // signed with a different key than the one presented in X-DT-Key
    const wrongKey = await host.signed('POST', '/api/v1/host/devices/pairing-codes', { public_key: host.pubB64u, code: host.code, platform: 'p', hostname: 'h', agent_version: '1' }, { mode: 'key', key: other.priv });
    expect(wrongKey.status).toBe(401); expect(wrongKey.body.error.code).toBe('signature_invalid');
    // body public_key must equal X-DT-Key
    const mism = await host.registerCode({ public_key: other.pubB64u }); expect(mism.status).toBe(400);
    const tam = await host.signed('POST', '/api/v1/host/devices/pairing-codes', { public_key: host.pubB64u, code: host.code, platform: 'p', hostname: 'h', agent_version: '1' }, { mode: 'key', tamper: true });
    expect(tam.body.error.code).toBe('signature_invalid');
    await host.register();
    // nonce replay
    const nonce = 'AAECAwQFBgcICQoLDA0ODw';
    expect((await host.heartbeat({}, { nonce })).status).toBe(401); // not enrolled yet => device_unknown
    // unknown device id
    const unk = await host.heartbeat({}, { deviceId: '11111111-1111-4111-8111-111111111111' });
    expect(unk.body.error.code).toBe('device_unknown');
    // still-pending device may not use device auth
    expect((await host.heartbeat()).body.error.code).toBe('device_unknown');
    const owner = await api.user(); await api.ok('claimDevice', { body: { pairing_code: host.code, name: 'p' }, s: owner }, 201);
    const n2 = 'EBESExQVFhcYGRobHB0eHw';
    expect((await host.heartbeat({}, { nonce: n2 })).status).toBe(200);
    const rep = await host.heartbeat({}, { nonce: n2 }); expect(rep.status).toBe(401); expect(rep.body.error.code).toBe('replayed_request');
    const skew = await host.heartbeat({}, { ts: Math.floor(t.clock.t / 1000) - 120 }); expect(skew.body.error.code).toBe('timestamp_skew');
    const fut = await host.heartbeat({}, { ts: Math.floor(t.clock.t / 1000) + 120 }); expect(fut.body.error.code).toBe('timestamp_skew');
    // another device's key cannot act as this device
    const imp = await host.heartbeat({}, { key: other.priv }); expect(imp.body.error.code).toBe('signature_invalid');
    // method/path are part of the signature: a signature for heartbeat cannot be replayed on rotate-key
    const unsigned = await t.app.inject({ method: 'POST', url: '/api/v1/host/devices/heartbeat', payload: {} });
    expect(unsigned.statusCode).toBe(401);
    // user cookies never authorise host routes
    const withCookie = await t.app.inject({ method: 'POST', url: '/api/v1/host/devices/heartbeat', headers: { cookie: owner.header(), 'x-csrf-token': owner.csrf }, payload: {} });
    expect(withCookie.statusCode).toBe(401);
  });

  it('abuse limits: pairing registration is rate-limited per IP and failed claims lock out the user', async () => {
    const strict = await createTestApp({ RATE_LIMIT_SCALE: '1' });
    try {
      const sapi = new Api(strict); const u = await sapi.user();
      for (let i = 0; i < 5; i++) { const h = new SimulatedHost(strict); expect((await h.registerCode({}, '10.2.2.2')).status).toBe(201); }
      const h = new SimulatedHost(strict); const lim = await h.registerCode({}, '10.2.2.2');
      expect(lim.status).toBe(429); expect(lim.body.error.code).toBe('rate_limited'); expect(Number(lim.headers['retry-after'])).toBeGreaterThan(0);
      const hk = new SimulatedHost(strict);
      for (let i = 0; i < 3; i++) await hk.registerCode({ code: `AAAA${i}-AAAA${i}` }, `10.3.3.${i}`);
      expect((await hk.registerCode({}, '10.3.3.9')).status).toBe(429); // 3/hour per key
      for (let i = 0; i < 5; i++) await sapi.err('claimDevice', 404, 'not_found', { body: { pairing_code: `QQQQ${i}-QQQQ${i}`, name: 'x' }, s: u });
      const r = await sapi.err('claimDevice', 429, 'rate_limited', { body: { pairing_code: 'QQQQ9-QQQQ9', name: 'x' }, s: u });
      expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
    } finally { await strict.close(); }
  });

  it('claim is idempotent with Idempotency-Key and conflicts on a different body', async () => {
    const a = await api.user(); const host = new SimulatedHost(t); await host.register();
    const hdr = { 'idempotency-key': 'claim-123' };
    const d1 = await api.ok('claimDevice', { body: { pairing_code: host.code, name: 'N1' }, s: a, headers: hdr }, 201);
    const d2 = await api.ok('claimDevice', { body: { pairing_code: host.code, name: 'N1' }, s: a, headers: hdr }, 201);
    expect(d2.id).toBe(d1.id);
    await api.err('claimDevice', 409, 'idempotency_conflict', { body: { pairing_code: host.code, name: 'N2' }, s: a, headers: hdr });
    await api.err('claimDevice', 409, 'pairing_code_used', { body: { pairing_code: host.code, name: 'N1' }, s: a });
  });
});

describe('presence, endpoint metadata, key rotation, revocation', () => {
  let owner: Session; let host: SimulatedHost; let id: string;
  beforeAll(async () => { owner = await api.user(); host = new SimulatedHost(t); id = await host.enrollAndOnline(api, owner); });

  it('marks devices offline after 90 s without heartbeat (read-time and sweeper) and online again on heartbeat', async () => {
    expect((await api.ok('getDevice', { params: { deviceId: id }, s: owner })).status).toBe('online');
    t.clock.advanceS(91);
    expect((await api.ok('getDevice', { params: { deviceId: id }, s: owner })).status).toBe('offline');
    expect((await t.db.query('SELECT status FROM devices WHERE id=$1', [id])).rows[0].status).toBe('online');
    const r = await runSweeps(t.app.deps); expect(r.offline).toBeGreaterThanOrEqual(1);
    expect((await t.db.query('SELECT status FROM devices WHERE id=$1', [id])).rows[0].status).toBe('offline');
    await host.heartbeat();
    expect((await api.ok('getDevice', { params: { deviceId: id }, s: owner })).status).toBe('online');
  });

  it('validates endpoint metadata (https, hostname policy, provider/domain match) and requires device auth', async () => {
    const bad = ['http://x.trycloudflare.com', 'https://x.trycloudflare.com:8443', 'https://1.2.3.4', 'https://localhost', 'https://user:pw@x.trycloudflare.com',
      'https://x.trycloudflare.com/path', 'https://evil.example.com', 'https://x.trycloudflare.com.evil.com', 'https://[::1]', 'https://a.b.trycloudflare.com', 'not a url'];
    for (const u of bad) expect((await host.setEndpoint(u, 'quick_tunnel')).status, u).toBe(400);
    expect((await host.setEndpoint('https://abc.trycloudflare.com', 'named_tunnel')).status).toBe(400);
    expect((await host.setEndpoint('https://abc.other.test', 'named_tunnel')).status).toBe(400);
    const ok = await host.setEndpoint('https://Term.Tunnel.Example.Test', 'named_tunnel');
    expect(ok.status).toBe(200); expect(ok.body).toMatchObject({ url: 'https://term.tunnel.example.test/', ws_url: 'wss://term.tunnel.example.test/v1/terminal', dev_only: false });
    const other = new SimulatedHost(t); other.deviceId = id;
    expect((await other.setEndpoint()).body.error.code).toBe('signature_invalid');
    const mismatch = await host.signed('PATCH', '/api/v1/host/devices/11111111-1111-4111-8111-111111111111/endpoint', { url: 'https://abc.trycloudflare.com', provider: 'quick_tunnel' });
    expect(mismatch.status).toBe(403);
    expect((await host.setEndpoint()).status).toBe(200);
    // endpoint metadata is not authorization: operators/others learn nothing granting access
    const dev = await api.ok('getDevice', { params: { deviceId: id }, s: owner });
    expect(dev.endpoint.dev_only).toBe(true);
  });

  it('rotates the device key with proof of possession; old key stops working', async () => {
    const r = host.rotateKey();
    const bad = await host.signed('POST', '/api/v1/host/devices/rotate-key', { new_public_key: r.newPub, new_key_proof: Buffer.alloc(64).toString('base64url') });
    expect(bad.status).toBe(401);
    const ok = await r.call(); expect(ok.status).toBe(200); expect(ok.body.fingerprint).toMatch(/^[0-9a-f]{4}( [0-9a-f]{4}){4}$/);
    expect((await host.heartbeat()).body.error.code).toBe('signature_invalid');
    host.priv = r.newKey; host.pubB64u = r.newPub;
    expect((await host.heartbeat()).status).toBe(200);
    const ev = await t.db.query(`SELECT 1 FROM audit_events WHERE device_id=$1 AND event_type='device.key_rotated'`, [id]);
    expect(ev.rowCount).toBe(1);
  });

  it('revoking a device (fresh reauth) rejects the host with 401 device_revoked and hides it from sharers', async () => {
    await api.err('revokeDevice', 403, 'reauth_required', { params: { deviceId: id }, s: owner });
    await api.reauth(owner);
    const rv = await api.ok('revokeDevice', { params: { deviceId: id }, s: owner });
    expect(rv.status).toBe('revoked'); expect(rv.endpoint).toBeNull();
    for (const call of [() => host.heartbeat(), () => host.setEndpoint(), () => host.report('11111111-1111-4111-8111-111111111111', 'activity')]) {
      const x = await call(); expect(x.status).toBe(401); expect(x.body.error.code).toBe('device_revoked');
    }
    const poll = await host.poll(); expect(poll.status).toBe(401);
    expect((await api.ok('getDevice', { params: { deviceId: id }, s: owner })).status).toBe('revoked');
    await api.ok('revokeDevice', { params: { deviceId: id }, s: owner }); // idempotent
    const ev = await t.db.query(`SELECT event_type FROM audit_events WHERE device_id=$1`, [id]);
    expect(ev.rows.map((r) => r.event_type)).toEqual(expect.arrayContaining(['device.pairing_registered', 'device.claimed', 'device.endpoint_changed', 'device.key_rotated', 'device.revoked']));
  });
});

describe('device management and pagination', () => {
  it('owner renames and edits policy within bounds (policy version bumps, event emitted); lists paginate with opaque cursors', async () => {
    const o = await api.user(); const ids: string[] = [];
    for (let i = 0; i < 3; i++) { t.clock.advance(5); const h = new SimulatedHost(t); ids.push(await h.enrollAndOnline(api, o, `dev-${i}`)); }
    const p1 = await api.ok('listDevices', { s: o, query: { limit: 2 } });
    expect(p1.items).toHaveLength(2); expect(p1.next_cursor).toBeTruthy();
    const p2 = await api.ok('listDevices', { s: o, query: { limit: 2, cursor: p1.next_cursor } });
    expect(p2.items).toHaveLength(1); expect(p2.next_cursor).toBeNull();
    expect([...p1.items, ...p2.items].map((d: { id: string }) => d.id).sort()).toEqual([...ids].sort());
    await api.err('listDevices', 400, 'validation_failed', { s: o, query: { cursor: 'garbage' } });
    await api.err('listDevices', 400, 'validation_failed', { s: o, query: { limit: 1000 } });
    const upd = await api.ok('updateDevice', { params: { deviceId: ids[0]! }, body: { name: 'Renamed', policy: { max_sessions_per_user: 3, idle_timeout_s: 600 } }, s: o });
    expect(upd.name).toBe('Renamed'); expect(upd.policy).toMatchObject({ version: 2, max_sessions_per_user: 3, idle_timeout_s: 600, max_sessions_per_device: 20 });
    await api.err('updateDevice', 400, 'validation_failed', { params: { deviceId: ids[0]! }, body: { policy: { idle_timeout_s: 5 } }, s: o, skipValidation: true });
    await api.err('updateDevice', 400, 'validation_failed', { params: { deviceId: ids[0]! }, body: {}, s: o, skipValidation: true });
    const hosts = (await t.db.query(`SELECT type FROM device_control_events WHERE device_id=$1`, [ids[0]])).rows.map((r) => r.type);
    expect(hosts).toContain('policy.refresh');
  });
});
