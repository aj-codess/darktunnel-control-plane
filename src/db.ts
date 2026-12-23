import pg from 'pg';
import type { Config } from './config.js';

export type Queryable = Pick<pg.Pool | pg.PoolClient, 'query'>;
export type Db = pg.Pool;

// timestamptz -> JS Date (default), bigint stays string; make count() friendly via ::int in SQL.
export function createPool(cfg: Pick<Config, 'databaseUrl' | 'databaseSsl' | 'databasePoolMax'>): Db {
  return new pg.Pool({
    connectionString: cfg.databaseUrl,
    max: cfg.databasePoolMax,
    ssl: cfg.databaseSsl ? { rejectUnauthorized: true } : undefined,
    statement_timeout: 15000,
    idle_in_transaction_session_timeout: 30000,
  });
}

export async function tx<T>(db: Db, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  const c = await db.connect();
  try {
    await c.query('BEGIN');
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    try { await c.query('ROLLBACK'); } catch { /* connection already broken */ }
    throw e;
  } finally {
    c.release();
  }
}
export const advisoryLock = (c: Queryable, key: string) => c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [key]);
