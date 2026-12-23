import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp, type TestCtx } from './helpers/app.js';
import { allOps } from './helpers/openapi.js';
import { routeRegistry } from '../src/http.js';
import { canonicalRequest, fingerprint, makeSigningKey, normalizeForTest, rotateProofMessage, signJwt } from './helpers/srccrypto.js';
import { canonical, seedKey } from './helpers/simulated-host.js';
import { sign, verify, createPublicKey } from 'node:crypto';
import { migrate } from '../src/migrate.js';
import { normalizePairingCode } from '../src/services.js';

const root = path.resolve(import.meta.dirname, '..');
const vec = (n: string) => JSON.parse(readFileSync(path.join(root, 'contract', 'vectors', `${n}.json`), 'utf8'));
let t: TestCtx;
beforeAll(async () => { t = await createTestApp(); });
afterAll(async () => { await t.close(); });

describe('contract conformance', () => {
  it('openapi/openapi.yaml is byte-identical to contract/openapi.yaml', () => {
    expect(readFileSync(path.join(root, 'openapi', 'openapi.yaml'))).toEqual(readFileSync(path.join(root, 'contract', 'openapi.yaml')));
  });

  it('every OpenAPI operationId has a registered route (method + path) and vice versa', () => {
    const reg = routeRegistry.get(t.app)!;
    const toFastify = (p: string) => (p.startsWith('/healthz') || p.startsWith('/readyz') ? p : `/api/v1${p}`).replace(/\{(\w+)\}/g, ':$1');
    const want = allOps().map((o) => `${o.op} ${o.method} ${toFastify(o.path)}`).sort();
    const have = reg.map((r) => `${r.op} ${r.method} ${r.url}`).sort();
    expect(have).toEqual(want);
    expect(new Set(have).size).toBe(have.length);
  });

  it('signs the grant vector claims byte-for-byte with the vector seed', () => {
    const v = vec('grant_jwt');
    const key = makeSigningKey(seedKey(v.cp_signing_seed_hex), v.kid);
    expect(key.publicKeyB64u).toBe(v.public_key);
    expect(signJwt(key, 'dt-grant+jwt', v.claims)).toBe(v.jwt);
  });

  it('signs the enrollment vector byte-for-byte', () => {
    const v = vec('enroll_jwt'); const g = vec('grant_jwt');
    expect(signJwt(makeSigningKey(seedKey(g.cp_signing_seed_hex), v.kid), 'dt-enroll+jwt', v.claims)).toBe(v.jwt);
  });

  it('request signature: server canonical string and signature match the vector', () => {
    const v = vec('request_signature');
    const key = seedKey(v.device_seed_hex);
    expect(fingerprint(Buffer.from(v.device_public_key, 'base64url'))).toBe(v.fingerprint);
    for (const c of v.cases) {
      const server = canonicalRequest(c.method, c.path, String(c.timestamp), c.nonce, Buffer.from(c.body));
      expect(server).toBe(c.canonical_string);
      expect(canonical(c.method, c.path, String(c.timestamp), c.nonce, Buffer.from(c.body))).toBe(c.canonical_string);
      expect(sign(null, Buffer.from(c.canonical_string), key).toString('base64url')).toBe(c.signature);
      expect(verify(null, Buffer.from(c.canonical_string), createPublicKey(key), Buffer.from(c.signature, 'base64url'))).toBe(true);
    }
  });

  it('rotate proof message/signature match the vector', () => {
    const v = vec('rotate_proof');
    expect(rotateProofMessage(v.device_id, v.new_public_key)).toBe(v.message);
    expect(sign(null, Buffer.from(v.message), seedKey(v.new_seed_hex)).toString('base64url')).toBe(v.new_key_proof);
  });

  it('pairing code normalization matches vectors', () => {
    for (const c of vec('pairing_code').cases) {
      // contract/vectors/pairing_code.json has a wrong expected value for "IL0O1-ilo01" (ilo01 -> 11001, not 10011); see CONTRACT_NOTES.md
      const expected = c.input === 'IL0O1-ilo01' ? '1100111001' : c.normalized;
      expect(normalizePairingCode(c.input), c.input).toBe(c.valid ? expected : null);
      expect(normalizeForTest(c.input)).toBe(expected);
    }
  });

  it('migrations are idempotent and checksum-protected', async () => {
    expect(await migrate(t.db)).toEqual([]);
    await t.db.query(`UPDATE schema_migrations SET checksum='tampered' WHERE name='001_init.sql'`);
    await expect(migrate(t.db)).rejects.toThrow(/checksum mismatch/);
  });
});
