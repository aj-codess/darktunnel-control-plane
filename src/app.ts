import { randomUUID } from 'node:crypto';
import type { Writable } from 'node:stream';
import Fastify, { type FastifyError, type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import type { Config } from './config.js';
import type { Clock, Deps } from './ctx.js';
import { systemClock } from './ctx.js';
import type { Db } from './db.js';
import { AppError } from './errors.js';
import { loggerOptions } from './logger.js';
import { createMailer, type Mailer } from './mailer.js';
import { loadKeyStore, type KeyStore } from './keys.js';
import { accountRoutes } from './routes/account.js';
import { deviceRoutes } from './routes/devices.js';
import { terminalRoutes } from './routes/terminal.js';
import { hostRoutes } from './routes/host.js';
import { opsRoutes } from './routes/ops.js';

export interface BuildOptions {
  cfg: Config; db: Db; clock?: Clock; mailer?: Mailer; keys?: KeyStore; logStream?: Writable;
}
export type App = FastifyInstance & { deps: Deps };

export async function buildApp(opts: BuildOptions): Promise<App> {
  const { cfg, db } = opts;
  const clock = opts.clock ?? systemClock;
  const app = Fastify({
    logger: loggerOptions(cfg.logLevel, opts.logStream),
    trustProxy: (cfg.trustProxy > 0 ? cfg.trustProxy : false) as unknown as boolean, // hop count; proxy-addr accepts numbers
    bodyLimit: 256 * 1024,
    genReqId: (req) => {
      const v = req.headers['x-request-id'];
      return typeof v === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(v) ? v : randomUUID();
    },
  }) as unknown as App;

  const keys = opts.keys ?? (await loadKeyStore(cfg, db, clock));
  const mailer = opts.mailer ?? createMailer(cfg, app.log);
  const deps: Deps = { cfg, db, clock, mailer, keys };
  app.decorate('deps', deps);

  await app.register(cookie);
  await app.register(cors, {
    origin: (origin, cb) => cb(null, !origin || cfg.corsAllowedOrigins.includes(origin)),
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'X-CSRF-Token', 'Idempotency-Key', 'X-Request-Id'],
    exposedHeaders: ['X-Request-Id', 'Retry-After'],
    maxAge: 600,
  });

  // Keep the exact request bytes: host requests are signed over the raw body hash.
  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (req, body, done) => {
    const buf = body as Buffer;
    req.rawBody = buf;
    if (buf.length === 0) return done(null, undefined);
    try { done(null, JSON.parse(buf.toString('utf8'))); } catch { done(new AppError('bad_request', 'Malformed JSON body'), undefined); }
  });

  app.addHook('onSend', async (req, reply) => {
    reply.header('x-request-id', req.id);
    reply.header('cache-control', 'no-store');
    reply.header('x-content-type-options', 'nosniff');
    reply.header('referrer-policy', 'no-referrer');
    reply.header('cross-origin-resource-policy', 'same-site');
  });

  app.setErrorHandler((err: FastifyError | AppError, req, reply) => {
    const envelope = (code: string, message: string, details?: Record<string, unknown>) =>
      ({ error: { code, message, request_id: String(req.id), ...(details ? { details } : {}) } });
    if (err instanceof AppError) {
      for (const [k, v] of Object.entries(err.headers ?? {})) reply.header(k, v);
      return reply.code(err.status).send(envelope(err.code, err.message, err.details));
    }
    const sc = (err as FastifyError).statusCode;
    if (sc && sc >= 400 && sc < 500) {
      const msg = sc === 413 ? 'Request body too large' : sc === 415 ? 'Unsupported content type' : 'Bad request';
      return reply.code(400).send(envelope('bad_request', msg));
    }
    req.log.error({ err: { name: err.name, message: err.message, stack: err.stack } }, 'unhandled error');
    return reply.code(500).send(envelope('internal_error', 'Internal server error'));
  });
  app.setNotFoundHandler((req, reply) => reply.code(404).send({ error: { code: 'not_found', message: 'Route not found', request_id: String(req.id) } }));

  opsRoutes(app, deps);
  accountRoutes(app, deps);
  deviceRoutes(app, deps);
  terminalRoutes(app, deps);
  hostRoutes(app, deps);

  return app;
}
