import type { FastifyServerOptions } from 'fastify';
import type { Writable } from 'node:stream';

export const REDACT_PATHS = [
  'req.headers.cookie', 'req.headers.authorization', 'req.headers["x-dt-signature"]', 'req.headers["x-csrf-token"]',
  'res.headers["set-cookie"]',
  '*.password', '*.new_password', '*.current_password', '*.token', '*.grant', '*.pairing_code', '*.code',
  '*.refresh_token', '*.csrf_token', '*.access_token', '*.enrollment', '*.private_key', '*.secret',
];

export function loggerOptions(level: string, stream?: Writable): FastifyServerOptions['logger'] {
  const opts = {
    level,
    redact: { paths: REDACT_PATHS, censor: '[REDACTED]' },
    serializers: {
      // Only safe request fields; never headers wholesale, bodies or query strings (could carry tokens).
      req: (r: { method: string; url: string; id: string; ip?: string }) => ({
        method: r.method, url: r.url.split('?')[0], id: r.id, remoteAddress: r.ip,
      }),
      res: (r: { statusCode: number }) => ({ statusCode: r.statusCode }),
    },
  };
  return stream ? { ...opts, stream } : opts;
}
