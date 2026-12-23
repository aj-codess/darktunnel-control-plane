import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { Writable } from 'node:stream';
import pg from 'pg';
import { buildApp, type App } from '../../src/app.js';
import { loadConfig, type Config } from '../../src/config.js';
import type { Clock } from '../../src/ctx.js';
import { MemoryMailer } from '../../src/mailer.js';
import { withDbName } from '../global-setup.js';

export class FakeClock implements Clock {
  constructor(public t = Date.now()) {}
  now(): Date { return new Date(this.t); }
  advance(ms: number): void { this.t += ms; }
  advanceS(s: number): void { this.t += s * 1000; }
}
export interface TestCtx {
  app: App; db: pg.Pool; cfg: Config; clock: FakeClock; mailer: MemoryMailer; logs: string[]; dbName: string; close: () => Promise<void>;
}
export const randomPem = (): string => generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
export const uniqueEmail = (p = 'u'): string => `${p}-${randomBytes(5).toString('hex')}@example.test`;
export const PASSWORD = 'correct horse battery staple';

export async function createTestApp(env: Record<string, string> = {}, signingPem = randomPem()): Promise<TestCtx> {
  const admin = process.env.DT_ADMIN_URL!;
  const dbName = `dt_t_${randomBytes(6).toString('hex')}`;
  const a = new pg.Client({ connectionString: admin });
  await a.connect();
  await a.query(`CREATE DATABASE ${dbName} TEMPLATE ${process.env.DT_TEMPLATE_DB!}`);
  await a.end();
  const cfg = loadConfig({
    NODE_ENV: 'test', DATABASE_URL: withDbName(admin, dbName), ISSUER: 'https://cp.test',
    SIGNING_KEY_B64: Buffer.from(signingPem).toString('base64'),
    PAIRING_PEPPER: 'pepper-pepper-pepper-pepper-pepper-0001', CSRF_SECRET: 'csrf-secret-csrf-secret-csrf-secret-02',
    WEB_BASE_URL: 'http://localhost:5173', CORS_ALLOWED_ORIGINS: 'http://localhost:5173', COOKIE_SECURE: 'false',
    MAIL_TRANSPORT: 'memory', ENDPOINT_ALLOWED_DOMAINS: 'tunnel.example.test', RATE_LIMIT_SCALE: '1000', LOG_LEVEL: 'info',
    ...env,
  } as NodeJS.ProcessEnv);
  const db = new pg.Pool({ connectionString: cfg.databaseUrl, max: 8 });
  const clock = new FakeClock();
  const mailer = new MemoryMailer();
  const logs: string[] = [];
  const logStream = new Writable({ write(chunk, _e, cb) { logs.push(String(chunk)); cb(); } });
  const app = await buildApp({ cfg, db, clock, mailer, logStream });
  await app.ready();
  return {
    app, db, cfg, clock, mailer, logs, dbName,
    close: async () => {
      await app.close(); await db.end();
      const c = new pg.Client({ connectionString: admin }); await c.connect();
      await c.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`); await c.end();
    },
  };
}
