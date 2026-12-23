import { loadConfig } from './config.js';
import { createPool } from './db.js';
import { migrate } from './migrate.js';
import { buildApp } from './app.js';
import { startSweeper } from './jobs.js';

async function main(): Promise<void> {
  const cfg = loadConfig();
  const db = createPool(cfg);
  if (cfg.autoMigrate) await migrate(db);
  const app = await buildApp({ cfg, db });
  if (cfg.env !== 'production') app.log.warn({ env: cfg.env }, 'running in non-production mode; development conveniences may be enabled');
  const stopSweeper = startSweeper(app.deps, app.log);
  await app.listen({ host: cfg.host, port: cfg.port });

  let closing = false;
  const shutdown = async (sig: string) => {
    if (closing) return; closing = true;
    app.log.info({ sig }, 'shutting down');
    stopSweeper();
    try { await app.close(); await db.end(); } finally { process.exit(0); }
  };
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}
main().catch((e: Error) => { console.error(`Fatal: ${e.message}`); process.exit(1); });
