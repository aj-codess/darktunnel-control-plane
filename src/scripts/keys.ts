import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createPool } from '../db.js';
import { makeSigningKey, loadPrivateKeyPem } from '../crypto.js';

const [, , cmd, ...args] = process.argv;
const flag = (n: string): string | undefined => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };

function snippet(issuer: string, keys: { kid: string; public_key: string }[]): string {
  return [
    '# Paste into the host agent config (config.yaml). Hosts PIN these keys; they never auto-trust fetched keys.',
    'control_plane:', `  issuer: "${issuer}"`, 'trusted_signing_keys:',
    ...keys.flatMap((k) => [`  - kid: "${k.kid}"`, `    public_key: "${k.public_key}"`]),
  ].join('\n');
}
const issuerEnv = process.env.ISSUER ?? 'https://cp.example.com';

async function withDb<T>(fn: (db: ReturnType<typeof createPool>) => Promise<T>): Promise<T> {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
  const db = createPool({ databaseUrl: process.env.DATABASE_URL, databaseSsl: process.env.DATABASE_SSL === 'true', databasePoolMax: 2 });
  try { return await fn(db); } finally { await db.end(); }
}

async function main(): Promise<void> {
  if (cmd === 'generate') {
    const out = path.resolve(flag('out') ?? './secrets/signing-key.pem');
    const { privateKey } = generateKeyPairSync('ed25519');
    const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 });
    writeFileSync(out, pem, { flag: 'wx', mode: 0o600 }); // wx: refuse to overwrite an existing key
    chmodSync(out, 0o600);
    const k = makeSigningKey(loadPrivateKeyPem(pem), flag('kid'));
    console.log(`Wrote private key (mode 0600): ${out}`);
    console.log(`kid:        ${k.kid}`);
    console.log(`public_key: ${k.publicKeyB64u}`);
    if (flag('kid')) console.log(`Set SIGNING_KEY_KID=${k.kid} in the control plane environment.`);
    console.log(`\n${snippet(issuerEnv, [{ kid: k.kid, public_key: k.publicKeyB64u }])}`);
  } else if (cmd === 'show') {
    const file = flag('file'); if (!file) throw new Error('usage: keys show --file <pem> [--kid id]');
    const k = makeSigningKey(loadPrivateKeyPem(readFileSync(file, 'utf8')), flag('kid'));
    console.log(snippet(issuerEnv, [{ kid: k.kid, public_key: k.publicKeyB64u }]));
  } else if (cmd === 'list' || cmd === 'export') {
    await withDb(async (db) => {
      const r = await db.query(`SELECT kid, public_key, status, created_at, retired_at FROM signing_key_metadata ORDER BY created_at`);
      if (cmd === 'list') console.table(r.rows.map((x) => ({ kid: x.kid, status: x.status, created_at: x.created_at.toISOString(), retired_at: x.retired_at?.toISOString() ?? '' })));
      else console.log(snippet(issuerEnv, r.rows.filter((x) => x.status !== 'retired')));
    });
  } else if (cmd === 'retire') {
    const kid = args[0];
    if (!kid) throw new Error('usage: keys:retire -- <kid>');
    await withDb(async (db) => {
      const r = await db.query(`UPDATE signing_key_metadata SET status='retired', retired_at=now() WHERE kid=$1 AND status='retiring' RETURNING kid`, [kid]);
      if (!r.rows[0]) throw new Error(`No retiring key '${kid}' (the active key cannot be retired; rotate first)`);
      console.log(`Retired ${kid}. Remove it from host configs once no outstanding grants/enrollments can use it.`);
    });
  } else {
    console.error('usage: keys <generate [--out file] [--kid id] | show --file pem | list | export | retire <kid>>');
    process.exit(2);
  }
}
main().catch((e: Error) => { console.error(e.message); process.exit(1); });
