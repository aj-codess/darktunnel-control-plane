import { readFileSync, statSync } from 'node:fs';
import type { Config } from './config.js';
import { tx, type Db } from './db.js';
import { loadPrivateKeyPem, makeSigningKey, type SigningKey } from './crypto.js';
import type { Clock } from './ctx.js';

export interface PublicKeyInfo { kid: string; alg: 'EdDSA'; public_key: string; status: 'active' | 'retiring'; not_before: string; not_after: string | null }

export class KeyStore {
  constructor(readonly active: SigningKey, private db: Db) {}
  async listPublic(): Promise<PublicKeyInfo[]> {
    const r = await this.db.query(`SELECT kid, public_key, status, created_at, retired_at FROM signing_key_metadata WHERE status IN ('active','retiring') ORDER BY (status='active') DESC, created_at DESC`);
    return r.rows.map((k) => ({
      kid: k.kid, alg: 'EdDSA' as const, public_key: k.public_key, status: k.status,
      not_before: (k.created_at as Date).toISOString(), not_after: k.retired_at ? (k.retired_at as Date).toISOString() : null,
    }));
  }
  async ready(): Promise<boolean> {
    const r = await this.db.query(`SELECT 1 FROM signing_key_metadata WHERE kid=$1 AND status='active'`, [this.active.kid]);
    return r.rowCount === 1;
  }
}

export function readSigningKeyMaterial(cfg: Pick<Config, 'env' | 'signingKeyFile' | 'signingKeyB64' | 'signingKeyKid'>): SigningKey {
  let pem: string;
  if (cfg.signingKeyFile) {
    const st = statSync(cfg.signingKeyFile);
    if (cfg.env === 'production' && (st.mode & 0o077) !== 0) {
      throw new Error(`SIGNING_KEY_FILE ${cfg.signingKeyFile} must not be accessible by group/others (chmod 600)`);
    }
    pem = readFileSync(cfg.signingKeyFile, 'utf8');
  } else if (cfg.signingKeyB64) {
    pem = Buffer.from(cfg.signingKeyB64, 'base64').toString('utf8');
  } else throw new Error('no signing key configured');
  return makeSigningKey(loadPrivateKeyPem(pem), cfg.signingKeyKid);
}

/** Load the private key from config and sync public metadata into the DB: new key becomes active, previous active becomes retiring. */
export async function loadKeyStore(cfg: Config, db: Db, clock: Clock): Promise<KeyStore> {
  const key = readSigningKeyMaterial(cfg);
  await tx(db, async (c) => {
    await c.query(`SELECT pg_advisory_xact_lock(hashtextextended('signing-keys',0))`);
    const now = clock.now();
    const existing = (await c.query('SELECT status FROM signing_key_metadata WHERE kid=$1', [key.kid])).rows[0];
    if (existing?.status === 'retired') throw new Error(`Signing key ${key.kid} was retired; refusing to use it for signing`);
    await c.query(`UPDATE signing_key_metadata SET status='retiring' WHERE status='active' AND kid<>$1`, [key.kid]);
    if (!existing) {
      await c.query(`INSERT INTO signing_key_metadata(kid, public_key, status, created_at) VALUES ($1,$2,'active',$3)`, [key.kid, key.publicKeyB64u, now]);
    } else {
      await c.query(`UPDATE signing_key_metadata SET status='active', retired_at=NULL WHERE kid=$1`, [key.kid]);
    }
  });
  return new KeyStore(key, db);
}
