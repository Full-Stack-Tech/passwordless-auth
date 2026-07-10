// SPDX-License-Identifier: AGPL-3.0-or-later
// The permission catalog and the built-in role→scope bundles. Model: a permission
// is `resource:action` (Cloudflare/Resend style); a role is a named bundle of
// permissions. These are SEEDED into org_scopes + org_roles + org_role_scopes at
// migrate time, so authorization always resolves from the database (the same path
// custom roles + scoped API keys will use later — no code fork needed).

/** Every permission the system understands. `reports:read:all` is the single line
 *  between a plain member and someone who can see the whole studio's reports. */
export const SCOPES = [
  { key: "reports:read", resource: "reports", action: "read", description: "Read reports you authored" },
  { key: "reports:read:all", resource: "reports", action: "read:all", description: "Read every member's reports (admin dashboard)" },
  { key: "reports:write", resource: "reports", action: "write", description: "Create and update reports" },
  { key: "reports:delete", resource: "reports", action: "delete", description: "Delete reports" },
  { key: "members:read", resource: "members", action: "read", description: "List studio members" },
  { key: "members:invite", resource: "members", action: "invite", description: "Invite people to the studio" },
  { key: "members:remove", resource: "members", action: "remove", description: "Remove studio members" },
  { key: "org:manage", resource: "org", action: "manage", description: "Rename the studio, manage roles" },
  { key: "subscriptions:read", resource: "subscriptions", action: "read", description: "See your notification subscriptions" },
  { key: "subscriptions:manage", resource: "subscriptions", action: "manage", description: "Subscribe / unsubscribe" },
] as const;

export type ScopeKey = (typeof SCOPES)[number]["key"];

const ALL: ScopeKey[] = SCOPES.map((s) => s.key);

/** Built-in system roles. `key` is stable; `id` is derived as `role_<key>`. */
export const SYSTEM_ROLES: { key: string; name: string; scopes: ScopeKey[] }[] = [
  { key: "owner", name: "Owner", scopes: ALL },
  {
    key: "admin",
    name: "Admin",
    // everything except transferring/renaming the studio itself
    scopes: ALL.filter((s) => s !== "org:manage"),
  },
  {
    key: "member",
    name: "Member",
    scopes: ["reports:read", "reports:write", "members:read", "subscriptions:read", "subscriptions:manage"],
  },
  {
    key: "viewer",
    name: "Viewer",
    scopes: ["reports:read", "members:read", "subscriptions:read"],
  },
];

/** Stable id for a built-in (system) role, e.g. "role_owner". */
export const systemRoleId = (key: string): string => `role_${key}`;

/** Pure check against an already-resolved scope set. */
export function hasScope(scopes: Iterable<string>, scope: string): boolean {
  for (const s of scopes) if (s === scope) return true;
  return false;
}

/** Thrown by requireScope. Carries an HTTP status so route layers can map it. */
export class OrgError extends Error {
  constructor(
    message: string,
    readonly status = 403,
    readonly code = "forbidden",
  ) {
    super(message);
    this.name = "OrgError";
  }
}
