// Usage: node run-fixtures.mjs   (requires: npm i ajv ajv-formats in a parent dir or NODE_PATH)
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const require = createRequire(import.meta.url);
const Ajv2020 = require('ajv/dist/2020');
const addFormats = require('ajv-formats');
const here = dirname(fileURLToPath(import.meta.url));
const names = ['client-messages', 'host-messages', 'grant-claims', 'enroll-claims', 'control-event'];
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
let fail = 0;
for (const n of names) {
  const validate = ajv.compile(JSON.parse(readFileSync(join(here, `${n}.schema.json`), 'utf8')));
  const fx = JSON.parse(readFileSync(join(here, 'fixtures', `${n}.json`), 'utf8'));
  fx.valid.forEach((v, i) => { if (!validate(v)) { fail++; console.error(`FAIL ${n} valid[${i}]`, validate.errors); } });
  fx.invalid.forEach((v, i) => { if (validate(v)) { fail++; console.error(`FAIL ${n} invalid[${i}] was accepted`); } });
  console.log(`${n}: ${fx.valid.length} valid, ${fx.invalid.length} invalid checked`);
}
if (fail) { console.error(`${fail} failures`); process.exit(1); }
console.log('all fixtures OK');
