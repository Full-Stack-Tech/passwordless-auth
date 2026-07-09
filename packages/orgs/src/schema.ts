// SPDX-License-Identifier: AGPL-3.0-or-later
// org_-prefixed schema. Portable across SQLite (D1 / node:sqlite / bun:sqlite)
// and Postgres — same conventions as passwordless-storage-sql: BIGINT for unix-ms
// timestamps, INTEGER for 0/1 flags, TEXT for ids + JSON. `CREATE TABLE IF NOT
// EXISTS` and `ON CONFLICT ... DO NOTHING` are valid in both dialects.
//
// GRANULAR-READY: org_membership_scopes, org_api_keys, and org_api_key_scopes are
// created day one but unused by the MVP. Turning on per-member overrides, custom
// roles, and scoped API keys later needs code only — no migration.

export const ORG_SCHEMA = /* sql */ `
CREATE TABLE IF NOT EXISTS org_orgs (
  id          TEXT PRIMARY KEY,
  slug        TEXT NOT NULL,
  name        TEXT NOT NULL,
  type        TEXT NOT NULL DEFAULT 'team',
  created_by  TEXT NOT NULL,
  created_at  BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS org_orgs_slug ON org_orgs (slug);
CREATE INDEX IF NOT EXISTS org_orgs_created_by ON org_orgs (created_by);

CREATE TABLE IF NOT EXISTS org_roles (
  id          TEXT PRIMARY KEY,
  org_id      TEXT,
  key         TEXT NOT NULL,
  name        TEXT NOT NULL,
  is_system   INTEGER NOT NULL DEFAULT 0,
  created_at  BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS org_roles_scope_key
  ON org_roles (COALESCE(org_id, '_system'), key);

CREATE TABLE IF NOT EXISTS org_scopes (
  key         TEXT PRIMARY KEY,
  resource    TEXT NOT NULL,
  action      TEXT NOT NULL,
  description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS org_role_scopes (
  role_id     TEXT NOT NULL,
  scope_key   TEXT NOT NULL,
  PRIMARY KEY (role_id, scope_key)
);

CREATE TABLE IF NOT EXISTS org_memberships (
  id          TEXT PRIMARY KEY,
  org_id      TEXT NOT NULL,
  user_id     TEXT NOT NULL,
  role_id     TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'active',
  created_at  BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS org_memberships_org_user
  ON org_memberships (org_id, user_id);
CREATE INDEX IF NOT EXISTS org_memberships_user ON org_memberships (user_id);

CREATE TABLE IF NOT EXISTS org_invites (
  id          TEXT PRIMARY KEY,
  org_id      TEXT NOT NULL,
  email       TEXT NOT NULL,
  role_id     TEXT NOT NULL,
  token_hash  TEXT NOT NULL,
  expires_at  BIGINT NOT NULL,
  invited_by  TEXT NOT NULL,
  accepted_at BIGINT,
  created_at  BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS org_invites_email ON org_invites (email);
CREATE INDEX IF NOT EXISTS org_invites_org ON org_invites (org_id);
CREATE UNIQUE INDEX IF NOT EXISTS org_invites_token ON org_invites (token_hash);

CREATE TABLE IF NOT EXISTS org_membership_scopes (
  membership_id TEXT NOT NULL,
  scope_key     TEXT NOT NULL,
  effect        TEXT NOT NULL DEFAULT 'grant',
  PRIMARY KEY (membership_id, scope_key)
);

CREATE TABLE IF NOT EXISTS org_api_keys (
  id           TEXT PRIMARY KEY,
  org_id       TEXT NOT NULL,
  name         TEXT NOT NULL,
  key_hash     TEXT NOT NULL,
  created_by   TEXT NOT NULL,
  created_at   BIGINT NOT NULL,
  last_used_at BIGINT,
  revoked_at   BIGINT
);
CREATE UNIQUE INDEX IF NOT EXISTS org_api_keys_hash ON org_api_keys (key_hash);
CREATE INDEX IF NOT EXISTS org_api_keys_org ON org_api_keys (org_id);

CREATE TABLE IF NOT EXISTS org_api_key_scopes (
  api_key_id  TEXT NOT NULL,
  scope_key   TEXT NOT NULL,
  PRIMARY KEY (api_key_id, scope_key)
);
`;

/** Individual statements, for drivers that execute one at a time. */
export const ORG_SCHEMA_STATEMENTS = ORG_SCHEMA.split(";")
  .map((s) => s.trim())
  .filter(Boolean)
  .map((s) => s + ";");
