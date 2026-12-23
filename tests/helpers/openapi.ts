import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import AjvMod from 'ajv/dist/2020.js';
import addFormatsMod from 'ajv-formats';
import type { ErrorObject } from 'ajv';

interface Validate { (d: unknown): boolean; errors?: ErrorObject[] | null }
interface AjvLike { addSchema(s: object, k: string): unknown; compile(s: object): Validate }
const Ajv2020 = ((AjvMod as unknown as { default?: unknown }).default ?? AjvMod) as unknown as new (o: object) => AjvLike;
const addFormats = ((addFormatsMod as unknown as { default?: unknown }).default ?? addFormatsMod) as unknown as (a: AjvLike) => void;
const fmt = (errs: ErrorObject[] | null | undefined): string[] => (errs ?? []).map((e) => `${e.instancePath} ${e.message}`);

export const OPENAPI_PATH = path.resolve(import.meta.dirname, '..', '..', 'openapi', 'openapi.yaml');
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export const doc: any = parseYaml(readFileSync(OPENAPI_PATH, 'utf8'));

const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats(ajv);
ajv.addSchema(doc, 'https://oa.test/api');

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function rewrite(node: any): any {
  if (Array.isArray(node)) return node.map(rewrite);
  if (node && typeof node === 'object') {
    const o: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node)) o[k] = k === '$ref' && typeof v === 'string' && v.startsWith('#/') ? `https://oa.test/api${v}` : rewrite(v);
    return o;
  }
  return node;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const resolveRef = (n: any): any => (n && n.$ref ? resolveRef(n.$ref.replace('#/', '').split('/').reduce((a: any, k: string) => a[k], doc)) : n);

export interface OpInfo { op: string; method: string; path: string; item: any; parameters: any[] } // eslint-disable-line @typescript-eslint/no-explicit-any
const ops = new Map<string, OpInfo>();
for (const [p, item] of Object.entries<any>(doc.paths)) { // eslint-disable-line @typescript-eslint/no-explicit-any
  for (const m of ['get', 'post', 'patch', 'delete', 'put']) {
    const o = item[m]; if (!o) continue;
    ops.set(o.operationId, { op: o.operationId, method: m.toUpperCase(), path: p, item: o, parameters: [...(item.parameters ?? []), ...(o.parameters ?? [])] });
  }
}
export const allOps = (): OpInfo[] => [...ops.values()];
export function opInfo(op: string): OpInfo { const o = ops.get(op); if (!o) throw new Error(`unknown operationId ${op}`); return o; }

const cache = new Map<string, Validate>();
function validator(key: string, schema: unknown) {
  let v = cache.get(key);
  if (!v) { v = ajv.compile(rewrite(schema)); cache.set(key, v); }
  return v;
}
export function validateRequestBody(op: string, body: unknown): string[] {
  const o = opInfo(op).item;
  const s = o.requestBody?.content?.['application/json']?.schema;
  if (!s) return [];
  const v = validator(`req:${op}`, s);
  return v(body) ? [] : fmt(v.errors);
}
export function validateResponse(op: string, status: number, body: unknown): string[] {
  const r = opInfo(op).item.responses[String(status)];
  if (!r) {
    // The OpenAPI file omits cross-cutting errors on many operations (CSRF/origin/rate limit/validation/auth).
    // They must still use the documented ErrorEnvelope (see CONTRACT_NOTES.md).
    if ([400, 401, 403, 404, 409, 410, 422, 429, 500, 503].includes(status)) return validateErrorEnvelope(body);
    return [`status ${status} is not documented for ${op}`];
  }
  const rr = resolveRef(r);
  const s = rr.content?.['application/json']?.schema;
  if (!s) return body === undefined || body === '' ? [] : [`${op} ${status} documents no body`];
  const v = validator(`res:${op}:${status}`, s);
  return v(body) ? [] : fmt(v.errors);
}

export function validateErrorEnvelope(body: unknown): string[] {
  const v = validator('err', { $ref: '#/components/schemas/ErrorEnvelope' });
  return v(body) ? [] : fmt(v.errors);
}
