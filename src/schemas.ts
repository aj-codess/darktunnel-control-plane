import { z } from 'zod';
import { AppError } from './errors.js';

export const uuid = z.string().uuid();
export const email = z.string().trim().max(254).email().transform((s) => s.toLowerCase());
export const password = z.string().min(12).max(128);
const dt = z.string().datetime({ offset: true });
const b64url = z.string().regex(/^[A-Za-z0-9_-]+$/);
const name80 = z.string().trim().min(1).max(80);
const S = <T extends z.ZodRawShape>(s: T) => z.object(s).strict();

export const RegisterRequest = S({ email, password, display_name: name80.optional() });
export const LoginRequest = S({ email, password: z.string().min(1).max(128) });
export const EmailRequest = S({ email });
export const TokenRequest = S({ token: z.string().min(16).max(256) });
export const PasswordResetConfirm = S({ token: z.string().min(16).max(256), new_password: password });
export const ReauthRequest = S({ password: z.string().min(1).max(128) });
export const ChangePasswordRequest = S({ current_password: z.string().min(1).max(128), new_password: password });

const policyFields = {
  max_sessions_per_user: z.number().int().min(1).max(100),
  max_sessions_per_device: z.number().int().min(1).max(200),
  idle_timeout_s: z.number().int().min(60).max(86400),
  max_session_s: z.number().int().min(300).max(604800),
  detach_grace_s: z.number().int().min(0).max(86400),
  offline_reconnect_grace_s: z.number().int().min(0).max(3600),
};
const atLeastOne = (o: object) => Object.keys(o).length > 0;
export const DeviceUpdateRequest = S({ name: name80.optional(), policy: S(policyFields).partial().refine(atLeastOne, 'at least one policy field').optional() }).refine(atLeastOne, 'at least one field');
export const PairingCodeRequest = S({ pairing_code: z.string().min(10).max(32) });
export const ClaimRequest = S({ pairing_code: z.string().min(10).max(32), name: name80 });
export const ShareCreateRequest = S({ email, role: z.enum(['operator', 'viewer']), expires_at: dt.nullable().optional() });
export const TerminalGrantRequest = S({
  cols: z.number().int().min(1).max(500), rows: z.number().int().min(1).max(200),
  cwd: z.string().min(1).max(1024).optional(), label: name80.optional(), workspace_id: uuid.optional(),
});
const tab = S({ id: uuid, label: name80, cwd: z.string().min(1).max(1024).optional(), session_id: uuid.nullable().optional() });
const tabs = z.array(tab).max(50);
export const WorkspaceWrite = S({ name: name80, device_id: uuid.nullable().optional(), tabs: tabs.optional() });
export const WorkspacePatch = S({ name: name80.optional(), device_id: uuid.nullable().optional(), tabs: tabs.optional() }).refine(atLeastOne, 'at least one field');

export const HostPairingCodeRequest = S({
  public_key: b64url, code: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{5}-?[0-9A-HJKMNP-TV-Z]{5}$/),
  platform: z.string().min(1).max(120), hostname: z.string().min(1).max(253), agent_version: z.string().min(1).max(32),
});
export const HostEnrollRequest = S({ device_id: uuid });
export const HeartbeatRequest = S({
  agent_version: z.string().min(1).max(32), uptime_s: z.number().int().min(0), policy_version_seen: z.number().int().min(0),
  ack_event_ids: z.array(z.number().int().min(1)).max(200),
  health: S({ control: z.enum(['ok', 'degraded']), tunnel: z.enum(['up', 'down', 'starting', 'disabled']), gateway: z.enum(['up', 'down']), remote_access: z.enum(['enabled', 'disabled']) }),
  active_session_count: z.number().int().min(0).max(1000), live_session_ids: z.array(uuid).max(200),
});
export const EndpointUpdateRequest = S({ url: z.string().max(300), provider: z.enum(['quick_tunnel', 'named_tunnel']) });
export const RotateKeyRequest = S({ new_public_key: b64url, new_key_proof: b64url });
export const AuthorizeRequest = S({ jti: z.string().min(16).max(64).regex(/^[A-Za-z0-9_-]+$/), kind: z.enum(['initial', 'reconnect']), user_id: uuid });
export const SessionEventRequest = S({
  type: z.enum(['started', 'attached', 'detached', 'terminated', 'lost', 'failed', 'activity']), at: dt,
  exit_code: z.number().int().nullable().optional(),
  reason: z.enum(['exited', 'terminated', 'idle_timeout', 'max_duration', 'revoked', 'lost', 'detach_expired', 'failed']).optional(),
  rows: z.number().int().min(1).max(200).optional(), cols: z.number().int().min(1).max(500).optional(),
});
export const PageQuery = z.object({ limit: z.coerce.number().int().min(1).max(100).default(50), cursor: z.string().min(1).max(512).optional() });

export function parse<T extends z.ZodTypeAny>(schema: T, data: unknown): z.infer<T> {
  const r = schema.safeParse(data);
  if (r.success) return r.data;
  const fields: Record<string, string> = {};
  for (const i of r.error.issues) fields[i.path.join('.') || '_'] ??= i.message;
  throw new AppError('validation_failed', 'Request validation failed', { fields });
}
