import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import type { TestCtx } from './app.js';

const b64u = (b: Buffer): string => b.toString('base64url');
const rawPub = (k: KeyObject): Buffer => Buffer.from(createPublicKey(k).export({ format: 'jwk' }).x as string, 'base64url');
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export const makeCode = (): string => { const b = randomBytes(10); let s = ''; for (const x of b) s += CROCKFORD[x % 32]; return `${s.slice(0, 5)}-${s.slice(5)}`; };

/** Independent implementation of the CONTRACT §3.2 signing scheme (does not import src/). */
export function canonical(method: string, path: string, ts: string, nonce: string, body: Buffer): string {
  return ['DT1', method.toUpperCase(), path, ts, nonce, createHash('sha256').update(body).digest('hex')].join('\n');
}
export function seedKey(seedHex: string): KeyObject {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

export interface HostRes { status: number; body: any; headers: Record<string, any> } // eslint-disable-line @typescript-eslint/no-explicit-any

export class SimulatedHost {
  priv: KeyObject; pubB64u: string; pubRaw: Buffer;
  deviceId = ''; code = makeCode(); enrollment = '';
  constructor(private t: TestCtx, key?: KeyObject) {
    this.priv = key ?? generateKeyPairSync('ed25519').privateKey;
    this.pubRaw = rawPub(this.priv); this.pubB64u = b64u(this.pubRaw);
  }
  get fingerprint(): string { return createHash('sha256').update(this.pubRaw).digest('hex').slice(0, 20).match(/.{4}/g)!.join(' '); }

  async signed(method: string, path: string, body: unknown, o: { mode?: 'device' | 'key'; ts?: number; nonce?: string; tamper?: boolean; key?: KeyObject; deviceId?: string; rawBody?: string; ip?: string } = {}): Promise<HostRes> {
    const raw = o.rawBody ?? (body === undefined ? '' : JSON.stringify(body));
    const buf = Buffer.from(raw);
    const ts = String(o.ts ?? Math.floor(this.t.clock.t / 1000));
    const nonce = o.nonce ?? b64u(randomBytes(16));
    const sig = b64u(sign(null, Buffer.from(canonical(method, path, ts, nonce, buf)), o.key ?? this.priv));
    const headers: Record<string, string> = { 'x-dt-timestamp': ts, 'x-dt-nonce': nonce, 'x-dt-signature': sig };
    if ((o.mode ?? 'device') === 'device') headers['x-dt-device'] = o.deviceId ?? this.deviceId; else headers['x-dt-key'] = this.pubB64u;
    if (buf.length) headers['content-type'] = 'application/json';
    const res = await this.t.app.inject({ method: method as 'POST', url: path, headers, payload: o.tamper ? raw + ' ' : raw, remoteAddress: o.ip });
    let b: any; try { b = res.body ? JSON.parse(res.body) : undefined; } catch { b = res.body; } // eslint-disable-line @typescript-eslint/no-explicit-any
    return { status: res.statusCode, body: b, headers: res.headers };
  }
  private p = (s: string) => `/api/v1/host${s}`;

  registerCode(extra: Record<string, unknown> = {}, ip?: string) {
    return this.signed('POST', this.p('/devices/pairing-codes'), { public_key: this.pubB64u, code: this.code, platform: 'Kali GNU/Linux Rolling x86_64', hostname: 'kali-test', agent_version: '1.0.0', ...extra }, { mode: 'key', ip });
  }
  async register(): Promise<string> {
    const r = await this.registerCode();
    if (r.status !== 201) throw new Error(`pairing registration failed: ${JSON.stringify(r.body)}`);
    this.deviceId = r.body.device_id; return this.deviceId;
  }
  poll() { return this.signed('POST', this.p('/devices/enroll'), { device_id: this.deviceId }, { mode: 'key' }); }
  async pollUntilEnrolled(): Promise<string> {
    const r = await this.poll();
    if (r.body.status !== 'enrolled') throw new Error(`not enrolled: ${JSON.stringify(r.body)}`);
    this.enrollment = r.body.enrollment; return this.enrollment;
  }
  heartbeat(over: Record<string, unknown> = {}, o: Parameters<SimulatedHost['signed']>[3] = {}) {
    return this.signed('POST', this.p('/devices/heartbeat'), {
      agent_version: '1.0.0', uptime_s: 100, policy_version_seen: 0, ack_event_ids: [],
      health: { control: 'ok', tunnel: 'up', gateway: 'up', remote_access: 'enabled' }, active_session_count: 0, live_session_ids: [], ...over,
    }, o);
  }
  setEndpoint(url = `https://abc-${randomBytes(3).toString('hex')}.trycloudflare.com`, provider: 'quick_tunnel' | 'named_tunnel' = 'quick_tunnel') {
    return this.signed('PATCH', this.p(`/devices/${this.deviceId}/endpoint`), { url, provider });
  }
  authorize(sessionId: string, jti: string, kind: 'initial' | 'reconnect', userId: string) {
    return this.signed('POST', this.p(`/terminal-sessions/${sessionId}/authorize`), { jti, kind, user_id: userId });
  }
  report(sessionId: string, type: string, extra: Record<string, unknown> = {}) {
    return this.signed('POST', this.p(`/terminal-sessions/${sessionId}/events`), { type, at: new Date(this.t.clock.t).toISOString(), ...extra });
  }
  rotateKey() {
    const n = generateKeyPairSync('ed25519').privateKey;
    const np = b64u(rawPub(n));
    const proof = b64u(sign(null, Buffer.from(`DT1-ROTATE\n${this.deviceId}\n${np}`), n));
    return { newKey: n, newPub: np, call: () => this.signed('POST', this.p('/devices/rotate-key'), { new_public_key: np, new_key_proof: proof }) };
  }
  /** Full enrollment helper: register, user claims, host polls, endpoint + heartbeat so the device is online and reachable. */
  async enrollAndOnline(api: import('./client.js').Api, owner: import('./client.js').Session, name = 'my-kali'): Promise<string> {
    await this.register();
    await api.ok('claimDevice', { body: { pairing_code: this.code, name }, s: owner }, 201);
    await this.pollUntilEnrolled();
    const e = await this.setEndpoint(); if (e.status !== 200) throw new Error(JSON.stringify(e.body));
    const h = await this.heartbeat(); if (h.status !== 200) throw new Error(JSON.stringify(h.body));
    return this.deviceId;
  }
}
