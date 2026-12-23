import {
  createHash, createHmac, createPrivateKey, createPublicKey, randomBytes, randomUUID, sign as edSign,
  verify as edVerify, timingSafeEqual, type KeyObject,
} from 'node:crypto';
import { hash as argonHash, verify as argonVerify, Algorithm } from '@node-rs/argon2';

export const b64u = (b: Buffer | Uint8Array): string => Buffer.from(b).toString('base64url');
const B64U_RE = /^[A-Za-z0-9_-]+$/;
export function fromB64u(s: string): Buffer | null {
  if (typeof s !== 'string' || !B64U_RE.test(s)) return null;
  const buf = Buffer.from(s, 'base64url');
  return buf.toString('base64url') === s ? buf : null;
}
export const sha256Hex = (d: string | Buffer): string => createHash('sha256').update(d).digest('hex');
export const randomToken = (bytes = 32): string => b64u(randomBytes(bytes));
export const newId = (): string => randomUUID();
export const hmacHex = (secret: string, data: string): string => createHmac('sha256', secret).update(data).digest('hex');

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a); const bb = Buffer.from(b);
  const len = Math.max(ab.length, bb.length, 1);
  const pa = Buffer.alloc(len); const pb = Buffer.alloc(len);
  ab.copy(pa); bb.copy(pb);
  return timingSafeEqual(pa, pb) && ab.length === bb.length;
}

// ---- passwords (Argon2id; OWASP baseline m=19456 KiB, t=2, p=1)
const ARGON = { algorithm: Algorithm.Argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 } as const;
export const hashPassword = (pw: string): Promise<string> => argonHash(pw, ARGON);
export async function verifyPassword(hash: string, pw: string): Promise<boolean> {
  try { return await argonVerify(hash, pw); } catch { return false; }
}
let dummyHash: Promise<string> | undefined;
/** Verify against a throwaway hash so unknown-user paths cost the same as known-user paths. */
export async function dummyVerify(pw: string): Promise<void> {
  dummyHash ??= hashPassword(randomToken(16));
  await verifyPassword(await dummyHash, pw);
}

// ---- Ed25519 helpers
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export function publicKeyFromRaw(raw: Buffer): KeyObject {
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
}
export function rawPublicKey(key: KeyObject): Buffer {
  const jwk = (key.type === 'private' ? createPublicKey(key) : key).export({ format: 'jwk' });
  return Buffer.from(jwk.x as string, 'base64url');
}
/** Parse a base64url Ed25519 public key; returns null when malformed or a trivially weak key. */
export function parsePublicKeyB64u(s: string): { raw: Buffer; key: KeyObject } | null {
  const raw = fromB64u(s);
  if (!raw || raw.length !== 32) return null;
  if (raw.every((x) => x === 0)) return null;
  try { return { raw, key: publicKeyFromRaw(raw) }; } catch { return null; }
}
export function ed25519Verify(pub: KeyObject, msg: Buffer | string, sig: Buffer): boolean {
  if (sig.length !== 64) return false;
  try { return edVerify(null, Buffer.from(msg), pub, sig); } catch { return false; }
}
/** Fingerprint per CONTRACT §3.1: first 20 hex chars of sha256(raw pubkey) as 5 groups of 4. */
export function fingerprintNoSpaces(raw: Buffer): string { return sha256Hex(raw).slice(0, 20); }
export function fingerprint(raw: Buffer): string { return fingerprintNoSpaces(raw).match(/.{4}/g)!.join(' '); }
export const fingerprintOfB64u = (pub: string): string => {
  const p = parsePublicKeyB64u(pub); if (!p) throw new Error('bad public key');
  return fingerprint(p.raw);
};

/** Canonical string for signed host requests (CONTRACT §3.2). */
export function canonicalRequest(method: string, pathWithQuery: string, ts: string, nonce: string, body: Buffer): string {
  return ['DT1', method.toUpperCase(), pathWithQuery, ts, nonce, sha256Hex(body)].join('\n');
}
export const rotateProofMessage = (deviceId: string, newPub: string): string => `DT1-ROTATE\n${deviceId}\n${newPub}`;

// ---- JWT (compact JWS, EdDSA only)
export interface SigningKey { kid: string; privateKey: KeyObject; publicKeyB64u: string }
export function loadPrivateKeyPem(pem: string): KeyObject {
  const k = createPrivateKey(pem);
  if (k.asymmetricKeyType !== 'ed25519') throw new Error('signing key must be Ed25519');
  return k;
}
export function deriveKid(pubB64u: string): string { return 'k-' + sha256Hex(pubB64u).slice(0, 10); }
export function makeSigningKey(privateKey: KeyObject, kid?: string): SigningKey {
  const pub = b64u(rawPublicKey(createPublicKey(privateKey)));
  return { kid: kid ?? deriveKid(pub), privateKey, publicKeyB64u: pub };
}
export function signJwt(key: SigningKey, typ: string, claims: Record<string, unknown>): string {
  const h = b64u(Buffer.from(JSON.stringify({ alg: 'EdDSA', typ, kid: key.kid })));
  const p = b64u(Buffer.from(JSON.stringify(claims)));
  const sig = edSign(null, Buffer.from(`${h}.${p}`), key.privateKey);
  return `${h}.${p}.${b64u(sig)}`;
}
