-- DarkTunnel control plane schema v1 (forward-only; see docs/UPGRADE_ROLLBACK_UNINSTALL.md)
CREATE TABLE users (
  id uuid PRIMARY KEY,
  email text NOT NULL UNIQUE CHECK (email = lower(email) AND char_length(email) <= 254),
  password_hash text NOT NULL,
  display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 80),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  email_verified_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE TABLE email_tokens (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('verify_email','password_reset')),
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL
);
CREATE INDEX email_tokens_user_idx ON email_tokens(user_id, kind);

CREATE TABLE user_sessions (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  refresh_token_hash text NOT NULL UNIQUE,
  prev_refresh_token_hash text,
  rotated_at timestamptz,
  access_token_hash text NOT NULL UNIQUE,
  access_expires_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  reauth_at timestamptz,
  user_agent text,
  ip_prefix text,
  created_at timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoke_reason text
);
CREATE INDEX user_sessions_user_idx ON user_sessions(user_id, created_at DESC);
CREATE INDEX user_sessions_prev_idx ON user_sessions(prev_refresh_token_hash) WHERE prev_refresh_token_hash IS NOT NULL;

CREATE TABLE devices (
  id uuid PRIMARY KEY,
  owner_user_id uuid REFERENCES users(id) ON DELETE RESTRICT,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  platform text NOT NULL,
  hostname text NOT NULL,
  agent_version text,
  public_key text NOT NULL UNIQUE,
  status text NOT NULL CHECK (status IN ('pending','online','offline','revoked')),
  last_seen_at timestamptz,
  health_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  endpoint_url text,
  endpoint_provider text CHECK (endpoint_provider IN ('quick_tunnel','named_tunnel')),
  endpoint_updated_at timestamptz,
  policy_json jsonb NOT NULL,
  policy_version integer NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
  claimed_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CHECK (status = 'pending' OR owner_user_id IS NOT NULL),
  CHECK ((endpoint_url IS NULL) = (endpoint_provider IS NULL))
);
CREATE INDEX devices_owner_idx ON devices(owner_user_id, created_at DESC);
CREATE INDEX devices_status_seen_idx ON devices(status, last_seen_at);

CREATE TABLE device_pairing_codes (
  id uuid PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  code_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  superseded_at timestamptz,
  created_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX device_pairing_codes_open_hash_idx ON device_pairing_codes(code_hash)
  WHERE consumed_at IS NULL AND superseded_at IS NULL;
CREATE INDEX device_pairing_codes_device_idx ON device_pairing_codes(device_id);

CREATE TABLE device_shares (
  id uuid PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  invited_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  invited_email text NOT NULL,
  role text NOT NULL CHECK (role IN ('operator','viewer')),
  status text NOT NULL CHECK (status IN ('pending','active','declined','revoked','expired')),
  created_by_user_id uuid NOT NULL REFERENCES users(id),
  expires_at timestamptz,
  accepted_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX device_shares_open_idx ON device_shares(device_id, invited_user_id) WHERE status IN ('pending','active');
CREATE INDEX device_shares_user_idx ON device_shares(invited_user_id, status);

CREATE TABLE workspaces (
  id uuid PRIMARY KEY,
  owner_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  device_id uuid REFERENCES devices(id) ON DELETE SET NULL,
  tabs jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(tabs) = 'array' AND jsonb_array_length(tabs) <= 50),
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE INDEX workspaces_owner_idx ON workspaces(owner_user_id, created_at DESC);

CREATE TABLE terminal_sessions (
  id uuid PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  initiating_user_id uuid NOT NULL REFERENCES users(id),
  status text NOT NULL CHECK (status IN ('starting','active','detached','terminating','terminated','failed','lost')),
  label text,
  workspace_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  cwd text,
  cols integer NOT NULL CHECK (cols BETWEEN 1 AND 500),
  rows integer NOT NULL CHECK (rows BETWEEN 1 AND 200),
  created_at timestamptz NOT NULL,
  last_activity_at timestamptz,
  detached_at timestamptz,
  ended_at timestamptz,
  end_reason text CHECK (end_reason IN ('exited','terminated','idle_timeout','max_duration','revoked','lost','detach_expired','failed')),
  exit_code integer,
  missing_count integer NOT NULL DEFAULT 0,
  metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX terminal_sessions_device_idx ON terminal_sessions(device_id, status);
CREATE INDEX terminal_sessions_user_idx ON terminal_sessions(initiating_user_id, status);

CREATE TABLE terminal_grants (
  jti text PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES terminal_sessions(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id),
  kind text NOT NULL CHECK (kind IN ('initial','reconnect')),
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX terminal_grants_session_idx ON terminal_grants(session_id);
CREATE INDEX terminal_grants_user_device_idx ON terminal_grants(user_id, device_id) WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE device_control_events (
  id bigserial PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  type text NOT NULL CHECK (type IN ('device.revoked','session.terminate','grants.revoke_user','policy.refresh')),
  data jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL,
  acked_at timestamptz
);
CREATE INDEX device_control_events_pending_idx ON device_control_events(device_id, id) WHERE acked_at IS NULL;

CREATE TABLE device_request_nonces (
  scope text NOT NULL,
  nonce text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (scope, nonce)
);
CREATE INDEX device_request_nonces_exp_idx ON device_request_nonces(expires_at);

CREATE TABLE audit_events (
  id uuid PRIMARY KEY,
  actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  subject_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  device_id uuid REFERENCES devices(id) ON DELETE SET NULL,
  event_type text NOT NULL CHECK (char_length(event_type) <= 64),
  outcome text NOT NULL CHECK (outcome IN ('success','failure','denied')),
  safe_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL
);
CREATE INDEX audit_events_device_idx ON audit_events(device_id, created_at DESC, id DESC);
CREATE INDEX audit_events_actor_idx ON audit_events(actor_user_id, created_at DESC, id DESC);
CREATE INDEX audit_events_subject_idx ON audit_events(subject_user_id, created_at DESC, id DESC);

CREATE TABLE signing_key_metadata (
  kid text PRIMARY KEY CHECK (kid ~ '^[A-Za-z0-9_-]{1,32}$'),
  public_key text NOT NULL,
  status text NOT NULL CHECK (status IN ('active','retiring','retired')),
  created_at timestamptz NOT NULL,
  retired_at timestamptz
);
CREATE UNIQUE INDEX signing_key_single_active_idx ON signing_key_metadata((status)) WHERE status = 'active';

CREATE TABLE idempotency_keys (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  endpoint text NOT NULL,
  key text NOT NULL,
  request_hash text NOT NULL,
  response_status integer NOT NULL,
  response_body jsonb NOT NULL,
  created_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, endpoint, key)
);

CREATE TABLE rate_limits (
  key text NOT NULL,
  window_start bigint NOT NULL,
  count integer NOT NULL,
  PRIMARY KEY (key, window_start)
);
