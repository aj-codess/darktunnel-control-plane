import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Config } from './config.js';
import type { Db } from './db.js';
import type { Mailer } from './mailer.js';
import type { KeyStore } from './keys.js';

export interface Clock { now(): Date }
export const systemClock: Clock = { now: () => new Date() };

export interface Deps { cfg: Config; db: Db; clock: Clock; mailer: Mailer; keys: KeyStore }

export interface UserRow {
  id: string; email: string; display_name: string; status: 'active' | 'disabled';
  email_verified_at: Date | null; created_at: Date;
}
export interface SessionRow {
  id: string; user_id: string; reauth_at: Date | null; expires_at: Date; absolute_expires_at: Date;
}
export interface UserCtx { user: UserRow; session: SessionRow }
export interface HostCtx {
  mode: 'device' | 'key';
  deviceId?: string;
  device?: DeviceRow;
  keyB64u?: string;
  keyRaw: Buffer;
  rateKey: string;
}
export interface DeviceRow {
  id: string; owner_user_id: string | null; name: string; platform: string; hostname: string;
  agent_version: string | null; public_key: string; status: 'pending' | 'online' | 'offline' | 'revoked';
  last_seen_at: Date | null; health_json: Record<string, unknown>; endpoint_url: string | null;
  endpoint_provider: 'quick_tunnel' | 'named_tunnel' | null; endpoint_updated_at: Date | null;
  policy_json: Record<string, number>; policy_version: number; claimed_at: Date | null;
  created_at: Date; updated_at: Date; revoked_at: Date | null;
}

export interface Ctx {
  req: FastifyRequest;
  reply: FastifyReply;
  deps: Deps;
  now: Date;
  user: UserCtx;      // present for auth 'user' | 'refresh' (refresh: session only valid; user loaded)
  host: HostCtx;      // present for auth 'host' | 'hostkey'
  body: unknown;
  params: Record<string, string>;
  query: Record<string, unknown>;
}

declare module 'fastify' {
  interface FastifyRequest { rawBody?: Buffer }
}
