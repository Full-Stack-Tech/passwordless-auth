// SPDX-License-Identifier: AGPL-3.0-or-later
// Optional HTTP layer. `createOrgRoutes({store, getSession})` returns a
// `handler(req) => Response | null` that mounts like the auth package's handler:
//   const r = await orgRoutes(req); if (r) return r;
// Returns null for unmatched paths so the app keeps routing. Email delivery for
// invites is delegated to an injected `sendInviteEmail` callback (an app concern).

import { OrgError, type ScopeKey } from "./scopes.js";
import type { OrgStore } from "./store.js";
import type { Invite, Org } from "./types.js";

type SessionUser = { id: string; email: string; displayName?: string | null };

export interface OrgRoutesConfig {
  store: OrgStore;
  /** Resolve the caller from the request (reuse the auth package's getSession). */
  getSession(req: Request): Promise<{ user: SessionUser } | null>;
  /** Defaults to "/api/orgs". */
  basePath?: string;
  /** Deliver an invite email. When omitted, the raw token is returned in the
   *  response so the caller can send it. */
  sendInviteEmail?(args: { invite: Invite; token: string; org: Org; invitedByEmail: string }): Promise<void>;
}

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

function mapError(e: unknown): Response {
  if (e instanceof OrgError) return json({ error: e.message, code: e.code }, e.status);
  return json({ error: String((e as Error)?.message || e), code: "internal" }, 500);
}

/** Resolve which org the request targets: `X-Org-Id` header (validated) or a
 *  sensible default (first team org, else first org). Null if the user has none. */
async function activeOrgId(store: OrgStore, userId: string, headerOrgId: string | null): Promise<string | null> {
  const orgs = await store.listOrgsForUser(userId);
  if (headerOrgId && orgs.some((o) => o.org.id === headerOrgId)) return headerOrgId;
  const team = orgs.find((o) => o.org.type === "team");
  return team?.org.id ?? orgs[0]?.org.id ?? null;
}

export function createOrgRoutes(config: OrgRoutesConfig) {
  const { store, getSession, sendInviteEmail } = config;
  const base = config.basePath ?? "/api/orgs";

  return async function handler(req: Request): Promise<Response | null> {
    const url = new URL(req.url);
    if (url.pathname !== base && !url.pathname.startsWith(base + "/")) return null;

    const session = await getSession(req);
    if (!session) return json({ error: "Authentication required" }, 401);
    const user = session.user;

    // Path segments after the base, e.g. ["orgId","members"].
    const rest = url.pathname.slice(base.length).replace(/^\/+/, "");
    const seg = rest ? rest.split("/") : [];
    const method = req.method;

    const require = async (orgId: string, scope: ScopeKey) => store.requireScope(user.id, orgId, scope);

    try {
      // GET /api/orgs/me — the SPA's bootstrap: orgs + roles + resolved scopes.
      if (seg.length === 1 && seg[0] === "me" && method === "GET") {
        const orgs = await store.listOrgsForUser(user.id);
        const activeId = await activeOrgId(store, user.id, req.headers.get("x-org-id"));
        return json({
          user: { id: user.id, email: user.email, displayName: user.displayName ?? null },
          activeOrgId: activeId,
          orgs: orgs.map((o) => ({
            id: o.org.id,
            name: o.org.name,
            slug: o.org.slug,
            type: o.org.type,
            role: o.roleKey,
            scopes: o.scopes,
          })),
        });
      }

      // POST /api/orgs — create a studio; caller becomes owner (self-serve onboarding).
      if (seg.length === 0 && method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { name?: string };
        if (!body.name || !body.name.trim()) return json({ error: "name is required" }, 400);
        const org = await store.createOrg({ name: body.name.trim(), createdBy: user.id, type: "team" });
        await store.addMember(org.id, user.id, "owner");
        return json({ org: { id: org.id, name: org.name, slug: org.slug, type: org.type, role: "owner" } }, 201);
      }

      // POST /api/orgs/invites/accept — body { token }.
      if (seg.length === 2 && seg[0] === "invites" && seg[1] === "accept" && method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { token?: string };
        if (!body.token) return json({ error: "token is required" }, 400);
        const { orgId } = await store.acceptInvite(body.token, user.id);
        const org = await store.getOrg(orgId);
        return json({ ok: true, orgId, org: org && { id: org.id, name: org.name, slug: org.slug } });
      }

      // Routes scoped to a specific org: /api/orgs/:id/...
      if (seg.length >= 1 && seg[0] !== "me" && seg[0] !== "invites") {
        const orgId = seg[0]!;

        // GET /api/orgs/:id/members
        if (seg.length === 2 && seg[1] === "members" && method === "GET") {
          await require(orgId, "members:read");
          return json({ members: await store.listMembers(orgId) });
        }

        // POST /api/orgs/:id/invites — body { email, role }
        if (seg.length === 2 && seg[1] === "invites" && method === "POST") {
          await require(orgId, "members:invite");
          const body = (await req.json().catch(() => ({}))) as { email?: string; role?: string };
          if (!body.email) return json({ error: "email is required" }, 400);
          const roleKey = body.role || "member";
          const { invite, token } = await store.createInvite({
            orgId,
            email: body.email,
            roleKey,
            invitedBy: user.id,
          });
          if (sendInviteEmail) {
            const org = await store.getOrg(orgId);
            if (org) await sendInviteEmail({ invite, token, org, invitedByEmail: user.email });
            return json({ ok: true, inviteId: invite.id, email: invite.email }, 201);
          }
          // No mailer wired: hand the token back so the caller can deliver it.
          return json({ ok: true, inviteId: invite.id, email: invite.email, token }, 201);
        }

        // DELETE /api/orgs/:id/members/:userId
        if (seg.length === 3 && seg[1] === "members" && method === "DELETE") {
          await require(orgId, "members:remove");
          await store.removeMember(orgId, seg[2]!);
          return json({ ok: true });
        }

        // POST /api/orgs/:id/members/:userId/role — body { role }
        if (seg.length === 4 && seg[1] === "members" && seg[3] === "role" && method === "POST") {
          await require(orgId, "org:manage");
          const body = (await req.json().catch(() => ({}))) as { role?: string };
          if (!body.role) return json({ error: "role is required" }, 400);
          await store.setMemberRole(orgId, seg[2]!, body.role);
          return json({ ok: true });
        }
      }

      return json({ error: "Not found" }, 404);
    } catch (e) {
      return mapError(e);
    }
  };
}
