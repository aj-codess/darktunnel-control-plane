import type { DeviceRow, UserRow } from './ctx.js';
import { fingerprintOfB64u } from './crypto.js';
import { iso, policyOf } from './services.js';

export const userJson = (u: UserRow) => ({
  id: u.id, email: u.email, display_name: u.display_name, email_verified: u.email_verified_at !== null,
  status: u.status, created_at: u.created_at.toISOString(),
});
export const userSummary = (id: string, display_name: string, email?: string) =>
  email === undefined ? { id, display_name } : { id, display_name, email };

export function endpointJson(d: Pick<DeviceRow, 'endpoint_url' | 'endpoint_provider' | 'endpoint_updated_at'>) {
  if (!d.endpoint_url || !d.endpoint_provider || !d.endpoint_updated_at) return null;
  const host = new URL(d.endpoint_url).hostname;
  return {
    url: d.endpoint_url, ws_url: `wss://${host}/v1/terminal`, provider: d.endpoint_provider,
    dev_only: d.endpoint_provider === 'quick_tunnel', updated_at: d.endpoint_updated_at.toISOString(),
  };
}

/** Presence: stored status, but a device that has missed the heartbeat window is reported offline even before the sweeper runs. */
export function effectiveStatus(d: Pick<DeviceRow, 'status' | 'last_seen_at'>, now: Date, offlineAfterS: number): DeviceRow['status'] {
  if (d.status === 'online' && (!d.last_seen_at || now.getTime() - d.last_seen_at.getTime() > offlineAfterS * 1000)) return 'offline';
  return d.status;
}

type DeviceJoin = DeviceRow & { role: 'owner' | 'operator' | 'viewer'; owner_name: string; owner_email: string };
export function deviceJson(d: DeviceJoin, viewerId: string, now: Date, offlineAfterS: number) {
  const isOwner = d.role === 'owner';
  return {
    id: d.id, name: d.name, platform: d.platform, agent_version: d.agent_version,
    status: effectiveStatus(d, now, offlineAfterS), last_seen_at: iso(d.last_seen_at), created_at: d.created_at.toISOString(),
    role: d.role,
    owner: userSummary(d.owner_user_id!, d.owner_name, d.owner_user_id === viewerId ? d.owner_email : undefined),
    endpoint: d.role === 'viewer' ? null : endpointJson(d),
    policy: isOwner ? policyOf(d) : null,
    fingerprint: isOwner ? fingerprintOfB64u(d.public_key) : null,
  };
}

export interface SessionJoin {
  id: string; device_id: string; device_name?: string; initiating_user_id: string; initiator_name: string;
  status: string; label: string | null; workspace_id: string | null; cols: number; rows: number; created_at: Date;
  last_activity_at: Date | null; detached_at: Date | null; ended_at: Date | null; end_reason: string | null; exit_code: number | null;
}
export function sessionJson(s: SessionJoin) {
  return {
    id: s.id, device_id: s.device_id, ...(s.device_name !== undefined ? { device_name: s.device_name } : {}),
    initiating_user: userSummary(s.initiating_user_id, s.initiator_name), status: s.status, label: s.label,
    workspace_id: s.workspace_id, cols: s.cols, rows: s.rows, created_at: s.created_at.toISOString(),
    last_activity_at: iso(s.last_activity_at), detached_at: iso(s.detached_at), ended_at: iso(s.ended_at),
    end_reason: s.end_reason, exit_code: s.exit_code,
  };
}

export const SESSION_SELECT = `s.id, s.device_id, d.name AS device_name, s.initiating_user_id, u.display_name AS initiator_name, s.status, s.label,
  s.workspace_id, s.cols, s.rows, s.created_at, s.last_activity_at, s.detached_at, s.ended_at, s.end_reason, s.exit_code`;

export interface ShareJoin {
  id: string; device_id: string; invited_email: string; invited_user_id: string; iname: string; role: string; status: string;
  expires_at: Date | null; created_at: Date; accepted_at: Date | null;
}
export function shareStatus(s: { status: string; expires_at: Date | null }, now: Date): string {
  if ((s.status === 'pending' || s.status === 'active') && s.expires_at && s.expires_at <= now) return 'expired';
  return s.status;
}
export const shareJson = (s: ShareJoin, now: Date) => ({
  id: s.id, device_id: s.device_id, invited_email: s.invited_email,
  invited_user: userSummary(s.invited_user_id, s.iname, s.invited_email),
  role: s.role, status: shareStatus(s, now), expires_at: iso(s.expires_at), created_at: s.created_at.toISOString(), accepted_at: iso(s.accepted_at),
});

export interface WorkspaceRow { id: string; name: string; device_id: string | null; tabs: unknown[]; created_at: Date; updated_at: Date }
export const workspaceJson = (w: WorkspaceRow) => ({
  id: w.id, name: w.name, device_id: w.device_id, tabs: w.tabs, created_at: w.created_at.toISOString(), updated_at: w.updated_at.toISOString(),
});

export const auditJson = (a: { id: string; actor_user_id: string | null; device_id: string | null; event_type: string; outcome: string; created_at: Date; safe_metadata: object }) => ({
  id: a.id, actor_user_id: a.actor_user_id, device_id: a.device_id, event_type: a.event_type, outcome: a.outcome,
  created_at: a.created_at.toISOString(), safe_metadata: a.safe_metadata,
});
