import pg from 'pg';
import { migrate } from '../src/migrate.js';

const ADMIN = process.env.TEST_DATABASE_URL ?? 'postgres://pgsuper@127.0.0.1:54329/postgres';
export const withDbName = (url: string, db: string): string => { const u = new URL(url); u.pathname = `/${db}`; return u.toString(); };

export default async function setup(): Promise<() => Promise<void>> {
  const name = `dt_tpl_${process.pid}_${Date.now()}`;
  const admin = new pg.Client({ connectionString: ADMIN });
  await admin.connect();
  await admin.query(`CREATE DATABASE ${name}`);
  const pool = new pg.Pool({ connectionString: withDbName(ADMIN, name), max: 2 });
  await migrate(pool);
  await pool.end();
  process.env.DT_TEMPLATE_DB = name;
  process.env.DT_ADMIN_URL = ADMIN;
  return async () => {
    await admin.query(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
    const left = await admin.query(`SELECT datname FROM pg_database WHERE datname LIKE 'dt_t\\_%'`);
    for (const r of left.rows) await admin.query(`DROP DATABASE IF EXISTS ${r.datname as string} WITH (FORCE)`);
    await admin.end();
  };
}
