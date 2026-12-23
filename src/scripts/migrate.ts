import { createPool } from '../db.js';
import { migrate } from '../migrate.js';

const url = process.env.DATABASE_URL;
if (!url) { console.error('DATABASE_URL is required'); process.exit(1); }
const db = createPool({ databaseUrl: url, databaseSsl: process.env.DATABASE_SSL === 'true', databasePoolMax: 2 });
migrate(db).then((applied) => {
  console.log(applied.length ? `Applied: ${applied.join(', ')}` : 'Database is up to date');
  return db.end();
}).catch((e: Error) => { console.error(e.message); process.exit(1); });
