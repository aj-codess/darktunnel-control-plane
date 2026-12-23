import { expect } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { TestCtx } from './app.js';
import { PASSWORD, uniqueEmail } from './app.js';
import { opInfo, validateRequestBody, validateResponse } from './openapi.js';

export class Session {
  cookies = new Map<string, string>();
  csrf = '';
  constructor(public email: string, public password = PASSWORD, public userId = '') {}
  header(): string { return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; '); }
}
export interface CallOpts {
  params?: Record<string, string>; query?: Record<string, string | number>; body?: unknown; s?: Session;
  headers?: Record<string, string>; ip?: string; skipValidation?: boolean; noCsrf?: boolean; rawBody?: string; skipResponseCheck?: boolean;
}
export interface Res { status: number; body: any; headers: Record<string, any>; raw: string } // eslint-disable-line @typescript-eslint/no-explicit-any

export class Api {
  constructor(readonly t: TestCtx) {}
  async call(op: string, o: CallOpts = {}): Promise<Res> {
    const info = opInfo(op);
    let url = info.path.replace(/\{(\w+)\}/g, (_m, k: string) => encodeURIComponent(o.params?.[k] ?? ''));
    if (!url.startsWith('/healthz') && !url.startsWith('/readyz')) url = `/api/v1${url}`;
    if (o.query) url += `?${new URLSearchParams(Object.entries(o.query).map(([k, v]) => [k, String(v)])).toString()}`;
    if (o.body !== undefined && !o.skipValidation) {
      const errs = validateRequestBody(op, o.body);
      expect(errs, `request body for ${op} must satisfy OpenAPI`).toEqual([]);
    }
    const headers: Record<string, string> = { ...(o.headers ?? {}) };
    if (o.s) {
      const c = o.s.header(); if (c) headers.cookie = c;
      if (info.method !== 'GET' && !o.noCsrf && o.s.csrf) headers['x-csrf-token'] = o.s.csrf;
    }
    const payload = o.rawBody ?? (o.body !== undefined ? JSON.stringify(o.body) : undefined);
    if (payload !== undefined) headers['content-type'] = 'application/json';
    const res = await this.t.app.inject({ method: info.method as 'GET', url, headers, payload, remoteAddress: o.ip });
    if (o.s) for (const c of res.cookies) {
      if (c.value === '' || (c.expires && c.expires.getTime() < Date.now())) o.s.cookies.delete(c.name); else o.s.cookies.set(c.name, c.value);
    }
    let body: any; // eslint-disable-line @typescript-eslint/no-explicit-any
    try { body = res.body ? JSON.parse(res.body) : undefined; } catch { body = res.body; }
    if (!o.skipResponseCheck) {
      const errs = validateResponse(op, res.statusCode, body);
      expect(errs, `response ${res.statusCode} of ${op} must satisfy OpenAPI: ${res.body.slice(0, 300)}`).toEqual([]);
    }
    return { status: res.statusCode, body, headers: res.headers, raw: res.body };
  }
  ok = async (op: string, o: CallOpts = {}, status?: number): Promise<any> => { // eslint-disable-line @typescript-eslint/no-explicit-any
    const r = await this.call(op, o);
    expect(r.status, `${op}: ${r.raw}`).toBe(status ?? (r.status >= 200 && r.status < 300 ? r.status : 200));
    return r.body;
  };
  err = async (op: string, status: number, code: string, o: CallOpts = {}): Promise<Res> => {
    const r = await this.call(op, o);
    expect({ status: r.status, code: r.body?.error?.code }, `${op}: ${r.raw}`).toEqual({ status, code });
    return r;
  };

  /** register -> verify email -> login. Returns a logged-in session. */
  async user(email = uniqueEmail(), ip?: string): Promise<Session> {
    const s = new Session(email);
    await this.ok('registerUser', { body: { email, password: s.password, display_name: email.split('@')[0] }, ip }, 201);
    const mail = this.t.mailer.last(email)!;
    const token = /token=([\w-]+)/.exec(mail.text)![1]!;
    await this.ok('verifyEmail', { body: { token }, ip }, 204);
    const r = await this.ok('login', { body: { email, password: s.password }, s, ip }, 200);
    s.csrf = r.csrf_token; s.userId = r.user.id;
    return s;
  }
  async reauth(s: Session): Promise<void> { await this.ok('reauthenticate', { body: { password: s.password }, s }, 200); }
}
export const randomIp = (): string => `10.${randomBytes(1)[0]}.${randomBytes(1)[0]}.${1 + (randomBytes(1)[0]! % 250)}`;
