export { canonicalRequest, fingerprint, makeSigningKey, rotateProofMessage, signJwt } from '../../src/crypto.js';
export const normalizeForTest = (s: string): string => s.toUpperCase().replace(/[-\s]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
