// Portable SQLite/D1 schema. Booleans are stored as 0/1 integers; JSON columns
// (transports, recovery_codes) hold serialized arrays. Table names are prefixed
// `pa_` so the auth store can coexist with an app's own tables in one database.

export const SCHEMA = /* sql */ `
CREATE TABLE IF NOT EXISTS pa_users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  email_verified INTEGER NOT NULL DEFAULT 0,
  display_name TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS pa_users_email ON pa_users (email);

CREATE TABLE IF NOT EXISTS pa_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  device_name TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS pa_credentials_user ON pa_credentials (user_id);

CREATE TABLE IF NOT EXISTS pa_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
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
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  data TEXT
);

CREATE TABLE IF NOT EXISTS pa_totp (
  user_id TEXT PRIMARY KEY,
  secret TEXT NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0,
  recovery_codes TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pa_rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
`;

/** Split into individual statements for drivers that execute one at a time
 *  (node:sqlite exec handles multi; D1 needs per-statement or batch). */
export const SCHEMA_STATEMENTS = SCHEMA.split(";")
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => s + ";");
