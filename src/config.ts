import { z } from 'zod';

const bool = z.enum(['true', 'false']).transform((v) => v === 'true');
const PLACEHOLDER = /change[-_ ]?me|placeholder|example|xxxx/i;

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  HOST: z.string().default('0.0.0.0'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  DATABASE_URL: z.string().min(1),
  DATABASE_SSL: bool.default('false'),
  DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
  ISSUER: z.string().min(1).max(256),
  SIGNING_KEY_FILE: z.string().optional(),
  SIGNING_KEY_B64: z.string().optional(),
  SIGNING_KEY_KID: z.string().regex(/^[A-Za-z0-9_-]{1,32}$/).optional(),
  PAIRING_PEPPER: z.string().min(32),
  CSRF_SECRET: z.string().min(32),
  WEB_BASE_URL: z.string().url(),
  CORS_ALLOWED_ORIGINS: z.string().default(''),
  COOKIE_SECURE: bool.default('true'),
  COOKIE_SAMESITE: z.enum(['strict', 'lax']).default('strict'),
  COOKIE_DOMAIN: z.string().optional(),
  TRUST_PROXY: z.coerce.number().int().min(0).max(10).default(0),
  MAIL_TRANSPORT: z.enum(['smtp', 'log', 'memory']).default('smtp'),
  MAIL_FROM: z.string().default('DarkTunnel <no-reply@localhost>'),
  SMTP_URL: z.string().optional(),
  ENDPOINT_ALLOWED_DOMAINS: z.string().default(''),
  ALLOW_QUICK_TUNNEL: bool.optional(),
  GRANT_TTL_S: z.coerce.number().int().min(30).max(120).default(90),
  MAX_LIVE_SESSIONS_PER_USER: z.coerce.number().int().min(1).max(1000).default(10),
  HEARTBEAT_OFFLINE_AFTER_S: z.coerce.number().int().min(30).max(3600).default(90),
  RATE_LIMIT_SCALE: z.coerce.number().int().min(1).max(100000).default(1),
  SWEEPER_INTERVAL_S: z.coerce.number().int().min(1).max(3600).default(15),
  AUTO_MIGRATE: bool.default('false'),
});

export interface Config {
  env: 'development' | 'test' | 'production';
  host: string; port: number; logLevel: string;
  databaseUrl: string; databaseSsl: boolean; databasePoolMax: number;
  issuer: string; signingKeyFile?: string; signingKeyB64?: string; signingKeyKid?: string;
  pairingPepper: string; csrfSecret: string; webBaseUrl: string;
  corsAllowedOrigins: string[]; cookieSecure: boolean; cookieSameSite: 'strict' | 'lax'; cookieDomain?: string;
  trustProxy: number;
  mailTransport: 'smtp' | 'log' | 'memory'; mailFrom: string; smtpUrl?: string;
  endpointAllowedDomains: string[]; allowQuickTunnel: boolean;
  grantTtlS: number; maxLivePerUser: number; offlineAfterS: number;
  rateLimitScale: number; sweeperIntervalS: number; autoMigrate: boolean;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const msgs = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`);
    throw new Error(`Invalid configuration:\n  ${msgs.join('\n  ')}`);
  }
  const e = parsed.data;
  const prod = e.NODE_ENV === 'production';
  const list = (s: string) => s.split(',').map((x) => x.trim()).filter(Boolean);
  const cfg: Config = {
    env: e.NODE_ENV, host: e.HOST, port: e.PORT, logLevel: e.LOG_LEVEL,
    databaseUrl: e.DATABASE_URL, databaseSsl: e.DATABASE_SSL, databasePoolMax: e.DATABASE_POOL_MAX,
    issuer: e.ISSUER, signingKeyFile: e.SIGNING_KEY_FILE, signingKeyB64: e.SIGNING_KEY_B64, signingKeyKid: e.SIGNING_KEY_KID,
    pairingPepper: e.PAIRING_PEPPER, csrfSecret: e.CSRF_SECRET, webBaseUrl: e.WEB_BASE_URL.replace(/\/+$/, ''),
    corsAllowedOrigins: list(e.CORS_ALLOWED_ORIGINS), cookieSecure: e.COOKIE_SECURE, cookieSameSite: e.COOKIE_SAMESITE,
    cookieDomain: e.COOKIE_DOMAIN, trustProxy: e.TRUST_PROXY,
    mailTransport: e.MAIL_TRANSPORT, mailFrom: e.MAIL_FROM, smtpUrl: e.SMTP_URL,
    endpointAllowedDomains: list(e.ENDPOINT_ALLOWED_DOMAINS).map((d) => d.toLowerCase().replace(/^\./, '')),
    allowQuickTunnel: e.ALLOW_QUICK_TUNNEL ?? !prod,
    grantTtlS: e.GRANT_TTL_S, maxLivePerUser: e.MAX_LIVE_SESSIONS_PER_USER, offlineAfterS: e.HEARTBEAT_OFFLINE_AFTER_S,
    rateLimitScale: e.RATE_LIMIT_SCALE, sweeperIntervalS: e.SWEEPER_INTERVAL_S, autoMigrate: e.AUTO_MIGRATE,
  };
  const problems: string[] = [];
  if (!cfg.signingKeyFile && !cfg.signingKeyB64) problems.push('SIGNING_KEY_FILE or SIGNING_KEY_B64 is required');
  if (cfg.signingKeyFile && cfg.signingKeyB64) problems.push('set only one of SIGNING_KEY_FILE / SIGNING_KEY_B64');
  if (cfg.mailTransport === 'smtp' && !cfg.smtpUrl) problems.push('SMTP_URL is required when MAIL_TRANSPORT=smtp');
  if (prod) {
    if (!cfg.cookieSecure) problems.push('COOKIE_SECURE must be true in production');
    if (cfg.mailTransport !== 'smtp') problems.push('MAIL_TRANSPORT must be smtp in production');
    if (cfg.rateLimitScale !== 1) problems.push('RATE_LIMIT_SCALE must be 1 in production');
    if (PLACEHOLDER.test(cfg.pairingPepper) || PLACEHOLDER.test(cfg.csrfSecret)) problems.push('PAIRING_PEPPER/CSRF_SECRET look like placeholders');
    if (!cfg.webBaseUrl.startsWith('https://')) problems.push('WEB_BASE_URL must be https in production');
    if (!cfg.issuer.trim()) problems.push('ISSUER required');
    if (cfg.corsAllowedOrigins.some((o) => !o.startsWith('https://'))) problems.push('CORS_ALLOWED_ORIGINS must be https origins in production');
    if (cfg.corsAllowedOrigins.includes('*')) problems.push('CORS_ALLOWED_ORIGINS must not contain *');
  }
  if (cfg.corsAllowedOrigins.includes('*')) problems.push('CORS_ALLOWED_ORIGINS must not contain * (credentials are used)');
  if (cfg.env !== 'test' && cfg.mailTransport === 'memory') problems.push('MAIL_TRANSPORT=memory is test-only');
  if (cfg.env === 'test' ? false : cfg.pairingPepper === cfg.csrfSecret) problems.push('PAIRING_PEPPER and CSRF_SECRET must differ');
  if (problems.length) throw new Error(`Invalid configuration:\n  ${problems.join('\n  ')}`);
  return cfg;
}
