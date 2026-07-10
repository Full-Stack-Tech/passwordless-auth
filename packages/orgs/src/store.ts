// SPDX-License-Identifier: AGPL-3.0-or-later
// The org/RBAC data layer. `createOrgStore(driver)` returns every query/mutation
// the app needs over the SAME D1 the auth store uses. Authorization always flows
// through resolveScopes() → the single chokepoint; never compare role strings.

import type { SqlDriver } from "./driver.js";
import { ORG_SCHEMA_STATEMENTS } from "./schema.js";
import { OrgError, SCOPES, SYSTEM_ROLES, systemRoleId, type ScopeKey } from "./scopes.js";
import type { Invite, MemberView, Membership, Org, OrgMembershipView, OrgType, OrgUser } from "./types.js";

const now = () => Date.now();
const uid = (prefix: string) => `${prefix}_${crypto.randomUUID().replace(/-/g, "")}`;

function slugify(name: string): string {
  const base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "studio";
  const suffix = crypto.randomUUID().slice(0, 6);
  return `${base}-${suffix}`;
}

async function sha256hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** A cryptographically strong opaque token (returned to the caller once). */
function randomToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Row shapes as stored (snake_case).
interface OrgRow {
  id: string;
  slug: string;
  name: string;
  type: string;
  created_by: string;
  created_at: number;
}
interface MembershipRow {
  id: string;
  org_id: string;
  user_id: string;
  role_id: string;
  status: string;
  created_at: number;
}
interface InviteRow {
  id: string;
  org_id: string;
  email: string;
  role_id: string;
  token_hash: string;
  expires_at: number;
  invited_by: string;
  accepted_at: number | null;
  created_at: number;
}

const toOrg = (r: OrgRow): Org => ({
  id: r.id,
  slug: r.slug,
  name: r.name,
  type: r.type as OrgType,
  createdBy: r.created_by,
  createdAt: Number(r.created_at),
});
const toMembership = (r: MembershipRow): Membership => ({
  id: r.id,
  orgId: r.org_id,
  userId: r.user_id,
  roleId: r.role_id,
  status: r.status as Membership["status"],
  createdAt: Number(r.created_at),
});
const toInvite = (r: InviteRow): Invite => ({
  id: r.id,
  orgId: r.org_id,
  email: r.email,
  roleId: r.role_id,
  expiresAt: Number(r.expires_at),
  invitedBy: r.invited_by,
  acceptedAt: r.accepted_at == null ? null : Number(r.accepted_at),
  createdAt: Number(r.created_at),
});

/** roleId → roleKey for a built-in system role ("role_owner" → "owner"). */
const roleKeyFromId = (roleId: string): string =>
  roleId.startsWith("role_") ? roleId.slice("role_".length) : roleId;

export interface OrgStore {
  migrate(): Promise<void>;
  createOrg(input: { name: string; createdBy: string; type?: OrgType; slug?: string }): Promise<Org>;
  getOrg(id: string): Promise<Org | null>;
  getOrgBySlug(slug: string): Promise<Org | null>;
  listOrgsForUser(userId: string): Promise<OrgMembershipView[]>;
  getMembership(orgId: string, userId: string): Promise<Membership | null>;
  addMember(orgId: string, userId: string, roleKey: string): Promise<Membership>;
  removeMember(orgId: string, userId: string): Promise<void>;
  setMemberRole(orgId: string, userId: string, roleKey: string): Promise<void>;
  listMembers(orgId: string): Promise<MemberView[]>;
  createInvite(input: {
    orgId: string;
    email: string;
    roleKey: string;
    invitedBy: string;
    ttlMs?: number;
  }): Promise<{ invite: Invite; token: string }>;
  acceptInvite(token: string, userId: string): Promise<{ orgId: string; membership: Membership }>;
  ensurePersonalOrg(user: OrgUser): Promise<Org>;
  resolveScopes(userId: string, orgId: string): Promise<string[]>;
  requireScope(userId: string, orgId: string, scope: ScopeKey): Promise<void>;
}

export function createOrgStore(driver: SqlDriver): OrgStore {
  async function seedRolesAndScopes(): Promise<void> {
    for (const s of SCOPES) {
      await driver.run(
        `INSERT INTO org_scopes (key, resource, action, description) VALUES (?, ?, ?, ?)
         ON CONFLICT (key) DO NOTHING`,
        [s.key, s.resource, s.action, s.description],
      );
    }
    for (const role of SYSTEM_ROLES) {
      const id = systemRoleId(role.key);
      await driver.run(
        `INSERT INTO org_roles (id, org_id, key, name, is_system, created_at) VALUES (?, NULL, ?, ?, 1, ?)
         ON CONFLICT (id) DO NOTHING`,
        [id, role.key, role.name, now()],
      );
      for (const scope of role.scopes) {
        await driver.run(
          `INSERT INTO org_role_scopes (role_id, scope_key) VALUES (?, ?)
           ON CONFLICT (role_id, scope_key) DO NOTHING`,
          [id, scope],
        );
      }
    }
  }

  const store: OrgStore = {
    async migrate() {
      for (const stmt of ORG_SCHEMA_STATEMENTS) await driver.run(stmt);
      await seedRolesAndScopes();
    },

    async createOrg({ name, createdBy, type = "team", slug }) {
      const org: Org = {
        id: uid("org"),
        slug: slug ?? slugify(name),
        name,
        type,
        createdBy,
        createdAt: now(),
      };
      await driver.run(
        `INSERT INTO org_orgs (id, slug, name, type, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
        [org.id, org.slug, org.name, org.type, org.createdBy, org.createdAt],
      );
      return org;
    },

    async getOrg(id) {
      const r = await driver.get<OrgRow>(`SELECT * FROM org_orgs WHERE id = ?`, [id]);
      return r ? toOrg(r) : null;
    },

    async getOrgBySlug(slug) {
      const r = await driver.get<OrgRow>(`SELECT * FROM org_orgs WHERE slug = ?`, [slug]);
      return r ? toOrg(r) : null;
    },

    async listOrgsForUser(userId) {
      const rows = await driver.all<OrgRow & { role_id: string }>(
        `SELECT o.*, m.role_id AS role_id
           FROM org_memberships m JOIN org_orgs o ON o.id = m.org_id
          WHERE m.user_id = ? AND m.status = 'active'
          ORDER BY o.created_at ASC`,
        [userId],
      );
      const views: OrgMembershipView[] = [];
      for (const r of rows) {
        const roleKey = roleKeyFromId(r.role_id);
        views.push({ org: toOrg(r), roleKey, scopes: await store.resolveScopes(userId, r.id) });
      }
      return views;
    },

    async getMembership(orgId, userId) {
      const r = await driver.get<MembershipRow>(
        `SELECT * FROM org_memberships WHERE org_id = ? AND user_id = ?`,
        [orgId, userId],
      );
      return r ? toMembership(r) : null;
    },

    async addMember(orgId, userId, roleKey) {
      const roleId = systemRoleId(roleKey);
      const existing = await store.getMembership(orgId, userId);
      if (existing) {
        // Re-activate / update role rather than duplicate.
        await driver.run(
          `UPDATE org_memberships SET role_id = ?, status = 'active' WHERE id = ?`,
          [roleId, existing.id],
        );
        return { ...existing, roleId, status: "active" };
      }
      const m: Membership = {
        id: uid("mem"),
        orgId,
        userId,
        roleId,
        status: "active",
        createdAt: now(),
      };
      await driver.run(
        `INSERT INTO org_memberships (id, org_id, user_id, role_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
        [m.id, m.orgId, m.userId, m.roleId, m.status, m.createdAt],
      );
      return m;
    },

    async removeMember(orgId, userId) {
      await driver.run(`DELETE FROM org_memberships WHERE org_id = ? AND user_id = ?`, [orgId, userId]);
    },

    async setMemberRole(orgId, userId, roleKey) {
      await driver.run(`UPDATE org_memberships SET role_id = ? WHERE org_id = ? AND user_id = ?`, [
        systemRoleId(roleKey),
        orgId,
        userId,
      ]);
    },

    async listMembers(orgId) {
      const rows = await driver.all<MembershipRow>(
        `SELECT * FROM org_memberships WHERE org_id = ? ORDER BY created_at ASC`,
        [orgId],
      );
      return rows.map((r) => ({
        userId: r.user_id,
        roleKey: roleKeyFromId(r.role_id),
        status: r.status as MemberView["status"],
        createdAt: Number(r.created_at),
      }));
    },

    async createInvite({ orgId, email, roleKey, invitedBy, ttlMs = 7 * 24 * 60 * 60 * 1000 }) {
      const token = randomToken();
      const invite: Invite = {
        id: uid("inv"),
        orgId,
        email: email.trim().toLowerCase(),
        roleId: systemRoleId(roleKey),
        expiresAt: now() + ttlMs,
        invitedBy,
        acceptedAt: null,
        createdAt: now(),
      };
      await driver.run(
        `INSERT INTO org_invites (id, org_id, email, role_id, token_hash, expires_at, invited_by, accepted_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
        [invite.id, invite.orgId, invite.email, invite.roleId, await sha256hex(token), invite.expiresAt, invite.invitedBy, invite.createdAt],
      );
      return { invite, token };
    },

    async acceptInvite(token, userId) {
      const hash = await sha256hex(token);
      const row = await driver.get<InviteRow>(`SELECT * FROM org_invites WHERE token_hash = ?`, [hash]);
      if (!row) throw new OrgError("Invite not found", 404, "invite_not_found");
      const invite = toInvite(row);
      if (invite.acceptedAt) throw new OrgError("Invite already used", 409, "invite_used");
      if (invite.expiresAt < now()) throw new OrgError("Invite expired", 410, "invite_expired");
      const roleKey = roleKeyFromId(invite.roleId);
      const membership = await store.addMember(invite.orgId, userId, roleKey);
      await driver.run(`UPDATE org_invites SET accepted_at = ? WHERE id = ?`, [now(), invite.id]);
      return { orgId: invite.orgId, membership };
    },

    async ensurePersonalOrg(user) {
      const existing = await driver.get<OrgRow>(
        `SELECT * FROM org_orgs WHERE type = 'personal' AND created_by = ? LIMIT 1`,
        [user.id],
      );
      if (existing) return toOrg(existing);
      const name = user.displayName || user.email || "My Studio";
      const org = await store.createOrg({ name, createdBy: user.id, type: "personal" });
      await store.addMember(org.id, user.id, "owner");
      return org;
    },

    async resolveScopes(userId, orgId) {
      const m = await store.getMembership(orgId, userId);
      if (!m || m.status !== "active") return [];
      const base = await driver.all<{ scope_key: string }>(
        `SELECT scope_key FROM org_role_scopes WHERE role_id = ?`,
        [m.roleId],
      );
      const set = new Set(base.map((r) => r.scope_key));
      // Per-membership overrides (granular-ready; empty for MVP roles).
      const overrides = await driver.all<{ scope_key: string; effect: string }>(
        `SELECT scope_key, effect FROM org_membership_scopes WHERE membership_id = ?`,
        [m.id],
      );
      for (const o of overrides) {
        if (o.effect === "deny") set.delete(o.scope_key);
        else set.add(o.scope_key);
      }
      return [...set];
    },

    async requireScope(userId, orgId, scope) {
      const scopes = await store.resolveScopes(userId, orgId);
      if (!scopes.includes(scope)) {
        throw new OrgError(`Missing required permission: ${scope}`, 403, "forbidden");
      }
    },
  };

  return store;
}

/** Memoized migration so concurrent requests in one isolate don't race the DDL.
 *  Mirrors the auth storage adapter's module-level-promise pattern. */
const migrations = new WeakMap<SqlDriver, Promise<void>>();
export function migrateOrgs(driver: SqlDriver): Promise<void> {
  let p = migrations.get(driver);
  if (!p) {
    p = createOrgStore(driver).migrate();
    migrations.set(driver, p);
  }
  return p;
}
