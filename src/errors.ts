export type ErrorCode =
  | 'validation_failed' | 'bad_request' | 'unauthenticated' | 'session_expired' | 'invalid_credentials'
  | 'signature_invalid' | 'timestamp_skew' | 'replayed_request' | 'device_revoked' | 'device_unknown'
  | 'forbidden' | 'email_not_verified' | 'account_locked' | 'reauth_required' | 'csrf_failed' | 'origin_denied'
  | 'not_found' | 'user_not_found' | 'conflict' | 'idempotency_conflict' | 'already_shared' | 'device_offline'
  | 'endpoint_unavailable' | 'pairing_code_used' | 'grant_already_consumed' | 'session_not_active'
  | 'pairing_code_expired' | 'token_expired' | 'grant_denied' | 'rate_limited' | 'quota_exceeded'
  | 'internal_error' | 'not_ready';

const STATUS: Record<ErrorCode, number> = {
  validation_failed: 400, bad_request: 400,
  unauthenticated: 401, session_expired: 401, invalid_credentials: 401, signature_invalid: 401,
  timestamp_skew: 401, replayed_request: 401, device_revoked: 401, device_unknown: 401,
  forbidden: 403, email_not_verified: 403, account_locked: 403, reauth_required: 403, csrf_failed: 403, origin_denied: 403,
  not_found: 404, user_not_found: 404,
  conflict: 409, idempotency_conflict: 409, already_shared: 409, device_offline: 409, endpoint_unavailable: 409,
  pairing_code_used: 409, grant_already_consumed: 409, session_not_active: 409,
  pairing_code_expired: 410, token_expired: 410,
  grant_denied: 422, rate_limited: 429, quota_exceeded: 429,
  internal_error: 500, not_ready: 503,
};

export class AppError extends Error {
  readonly status: number;
  constructor(
    readonly code: ErrorCode,
    message: string,
    readonly details?: Record<string, unknown>,
    readonly headers?: Record<string, string>,
  ) {
    super(message);
    this.status = STATUS[code];
  }
}

export const notFound = (what = 'Resource') => new AppError('not_found', `${what} not found`);
export const forbidden = (msg = 'Not allowed') => new AppError('forbidden', msg);
