import { importJWK, jwtVerify, decodeProtectedHeader } from 'jose';
import type { Api } from './client.js';

/** Independent verifier (jose) mirroring the host's checks from CONTRACT §4. */
export async function verifyJwt(jwt: string, pubB64u: string, o: { typ: string; issuer: string; audience: string; now: Date }) {
  const key = await importJWK({ kty: 'OKP', crv: 'Ed25519', x: pubB64u }, 'EdDSA');
  const r = await jwtVerify(jwt, key, { algorithms: ['EdDSA'], typ: o.typ, issuer: o.issuer, audience: o.audience, currentDate: o.now, clockTolerance: 5 });
  return { claims: r.payload as Record<string, any>, header: r.protectedHeader }; // eslint-disable-line @typescript-eslint/no-explicit-any
}
export async function trustedKeys(api: Api): Promise<Map<string, string>> {
  const r = await api.ok('listSigningKeys', {});
  return new Map<string, string>(r.keys.map((k: { kid: string; public_key: string }) => [k.kid, k.public_key]));
}
export async function verifyGrant(api: Api, jwt: string, deviceId: string, now: Date) {
  const kid = decodeProtectedHeader(jwt).kid!;
  const pub = (await trustedKeys(api)).get(kid);
  if (!pub) throw new Error(`unknown kid ${kid}`);
  return verifyJwt(jwt, pub, { typ: 'dt-grant+jwt', issuer: api.t.cfg.issuer, audience: `dt-host:${deviceId}`, now });
}
