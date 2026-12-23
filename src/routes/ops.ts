import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { FastifyInstance } from 'fastify';
import { AppError } from '../errors.js';
import type { Deps } from '../ctx.js';
import { defineRoute } from '../http.js';
import { rateHit } from '../services.js';

const here = path.dirname(fileURLToPath(import.meta.url));

export function opsRoutes(app: FastifyInstance, deps: Deps): void {
  defineRoute(app, deps, { op: 'getLiveness', method: 'GET', url: '/healthz', auth: 'none', handler: async () => ({ status: 'ok' }) });
  defineRoute(app, deps, { op: 'getReadiness', method: 'GET', url: '/readyz', auth: 'none', handler: async () => {
    try {
      await deps.db.query('SELECT 1');
      if (!(await deps.keys.ready())) throw new Error('signing key not registered');
    } catch {
      throw new AppError('not_ready', 'Service is not ready');
    }
    return { status: 'ok' };
  } });
  defineRoute(app, deps, { op: 'listSigningKeys', method: 'GET', url: '/api/v1/signing-keys', auth: 'none', handler: async (c) => {
    await rateHit(deps, deps.db, `keys:ip:${c.req.ip}`, 60, 60);
    return { issuer: deps.cfg.issuer, keys: await deps.keys.listPublic() };
  } });

  // Convenience (not part of the contract's operation list): the frozen OpenAPI document.
  app.get('/api/v1/openapi.yaml', async (_req, reply) => {
    const file = path.resolve(here, '..', '..', 'openapi', 'openapi.yaml');
    return reply.type('application/yaml').send(await readFile(file, 'utf8'));
  });
}
