// SPDX-License-Identifier: AGPL-3.0-or-later
// Portable schema for SQLite (D1 / node:sqlite / bun:sqlite) AND Postgres.
//
// Timestamps and the WebAuthn signature counter use BIGINT: unix-ms values and
// uint32 counters overflow Postgres's 32-bit INTEGER. SQLite treats BIGINT as
// INTEGER affinity, so the one schema works everywhere. Boolean flags and small
// counters stay INTEGER (0/1). JSON columns (transports, recovery_codes) are
// TEXT. `ON CONFLICT ... DO UPDATE` and `CREATE INDEX IF NOT EXISTS` are valid
// in both dialects. Tables are `pa_`-prefixed to coexist with an app's schema.

export const SCHEMA = /* sql */ `
CREATE TABLE IF NOT EXISTS pa_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  display_name TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS pa_users_email ON pa_users (email);

CREATE TABLE IF NOT EXISTS pa_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  counter BIGINT NOT NULL DEFAULT 0,
  transports TEXT,
  device_name TEXT,
  created_at BIGINT NOT NULL,
  last_used_at BIGINT
);
CREATE INDEX IF NOT EXISTS pa_credentials_user ON pa_credentials (user_id);

CREATE TABLE IF NOT EXISTS pa_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  created_at BIGINT NOT NULL,
  mfa_satisfied INTEGER NOT NULL DEFAULT 0,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS pa_sessions_user ON pa_sessions (user_id);

CREATE TABLE IF NOT EXISTS pa_verifications (
  id TEXT PRIMARY KEY,
  identifier TEXT NOT NULL,
  type TEXT NOT NULL,
  hash TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL,
  data TEXT
);

CREATE TABLE IF NOT EXISTS pa_totp (
  user_id TEXT PRIMARY KEY,
  secret TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  recovery_codes TEXT NOT NULL DEFAULT '[]',
  created_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS pa_rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS pa_recovery (
  user_id TEXT PRIMARY KEY,
  codes TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS pa_auth_events (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  type TEXT NOT NULL,
  detail TEXT,
  ip TEXT,
  user_agent TEXT,
  created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS pa_auth_events_user ON pa_auth_events (user_id, created_at);

CREATE TABLE IF NOT EXISTS pa_oauth_accounts (
  provider TEXT NOT NULL,
  provider_account_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (provider, provider_account_id)
);
CREATE INDEX IF NOT EXISTS pa_oauth_accounts_user ON pa_oauth_accounts (user_id);
`;

/** Individual statements, for drivers that execute one at a time. */
export const SCHEMA_STATEMENTS = SCHEMA.split(";")
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => s + ";");