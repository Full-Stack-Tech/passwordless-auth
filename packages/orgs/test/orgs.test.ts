import { Database } from "bun:sqlite";
import { beforeEach, describe, expect, test } from "bun:test";
import { createOrgStore, OrgError, type SqlDriver } from "../src/index.js";

// Inline bun:sqlite driver (structurally the SqlDriver) so the package stays
// dependency-free — identical shape to storage-sql's sqliteDriver.
function bunDriver(db: Database): SqlDriver {
  return {
    async run(sql, params = []) {
      db.prepare(sql).run(...(params as any[]));
    },
    async get<T>(sql: string, params: unknown[] = []) {
      return (db.prepare(sql).get(...(params as any[])) as T) ?? null;
    },
    async all<T>(sql: string, params: unknown[] = []) {
      return db.prepare(sql).all(...(params as any[])) as T[];
    },
    async exec(sql) {
      db.exec(sql);
    },
  };
}

function freshStore() {
  const db = new Database(":memory:");
  return createOrgStore(bunDriver(db));
}

describe("passwordless-orgs", () => {
  let store: ReturnType<typeof freshStore>;
  beforeEach(async () => {
    store = freshStore();
    await store.migrate();
  });

  test("migrate is idempotent", async () => {
    await store.migrate();
    await store.migrate(); // must not throw on re-seed
    const org = await store.createOrg({ name: "Acme Architects", createdBy: "u1" });
    expect(org.id).toStartWith("org_");
    expect(org.slug).toContain("acme-architects");
  });

  test("owner resolves ALL scopes incl org:manage", async () => {
    const org = await store.createOrg({ name: "Studio", createdBy: "owner1" });
    await store.addMember(org.id, "owner1", "owner");
    const scopes = await store.resolveScopes("owner1", org.id);
    expect(scopes).toContain("reports:read:all");
    expect(scopes).toContain("org:manage");
    expect(scopes).toContain("members:remove");
    expect(scopes.length).toBe(10);
  });

  test("member can write but not read:all or delete", async () => {
    const org = await store.createOrg({ name: "Studio", createdBy: "o" });
    await store.addMember(org.id, "m1", "member");
    const scopes = await store.resolveScopes("m1", org.id);
    expect(scopes).toContain("reports:read");
    expect(scopes).toContain("reports:write");
    expect(scopes).not.toContain("reports:read:all");
    expect(scopes).not.toContain("reports:delete");
    expect(scopes).not.toContain("org:manage");
  });

  test("admin has read:all + delete but not org:manage", async () => {
    const org = await store.createOrg({ name: "S", createdBy: "o" });
    await store.addMember(org.id, "a1", "admin");
    const scopes = await store.resolveScopes("a1", org.id);
    expect(scopes).toContain("reports:read:all");
    expect(scopes).toContain("reports:delete");
    expect(scopes).toContain("members:invite");
    expect(scopes).not.toContain("org:manage");
  });

  test("viewer is read-only", async () => {
    const org = await store.createOrg({ name: "S", createdBy: "o" });
    await store.addMember(org.id, "v1", "viewer");
    const scopes = await store.resolveScopes("v1", org.id);
    expect(scopes.sort()).toEqual(["members:read", "reports:read", "subscriptions:read"]);
  });

  test("requireScope throws OrgError(403) when missing", async () => {
    const org = await store.createOrg({ name: "S", createdBy: "o" });
    await store.addMember(org.id, "v1", "viewer");
    await expect(store.requireScope("v1", org.id, "reports:write")).rejects.toBeInstanceOf(OrgError);
    // owner passes
    await store.addMember(org.id, "o", "owner");
    await expect(store.requireScope("o", org.id, "reports:write")).resolves.toBeUndefined();
  });

  test("non-member resolves to no scopes", async () => {
    const org = await store.createOrg({ name: "S", createdBy: "o" });
    expect(await store.resolveScopes("stranger", org.id)).toEqual([]);
  });

  test("ensurePersonalOrg is idempotent", async () => {
    const u = { id: "user_x", email: "x@example.com", displayName: "X" };
    const a = await store.ensurePersonalOrg(u);
    const b = await store.ensurePersonalOrg(u);
    expect(a.id).toBe(b.id);
    expect(a.type).toBe("personal");
    const scopes = await store.resolveScopes(u.id, a.id);
    expect(scopes).toContain("org:manage"); // owner of their personal org
  });

  test("invite → accept grants the invited role; second accept fails", async () => {
    const org = await store.createOrg({ name: "Acme", createdBy: "owner1" });
    await store.addMember(org.id, "owner1", "owner");
    const { token } = await store.createInvite({
      orgId: org.id,
      email: "hire@acme.com",
      roleKey: "member",
      invitedBy: "owner1",
    });
    const { orgId } = await store.acceptInvite(token, "newuser");
    expect(orgId).toBe(org.id);
    const scopes = await store.resolveScopes("newuser", org.id);
    expect(scopes).toContain("reports:write");
    // token is single-use
    await expect(store.acceptInvite(token, "newuser")).rejects.toBeInstanceOf(OrgError);
  });

  test("bad invite token is rejected", async () => {
    await expect(store.acceptInvite("deadbeef", "u")).rejects.toMatchObject({ code: "invite_not_found" });
  });

  test("listOrgsForUser returns orgs with role + scopes; removeMember revokes", async () => {
    const o1 = await store.createOrg({ name: "One", createdBy: "u1" });
    await store.addMember(o1.id, "u1", "owner");
    const o2 = await store.createOrg({ name: "Two", createdBy: "z" });
    await store.addMember(o2.id, "u1", "viewer");
    const orgs = await store.listOrgsForUser("u1");
    expect(orgs.length).toBe(2);
    const one = orgs.find((o) => o.org.id === o1.id)!;
    expect(one.roleKey).toBe("owner");
    expect(one.scopes).toContain("org:manage");

    await store.removeMember(o1.id, "u1");
    expect(await store.resolveScopes("u1", o1.id)).toEqual([]);
    expect((await store.listOrgsForUser("u1")).length).toBe(1);
  });

  test("setMemberRole changes resolved scopes", async () => {
    const org = await store.createOrg({ name: "S", createdBy: "o" });
    await store.addMember(org.id, "u", "viewer");
    expect(await store.resolveScopes("u", org.id)).not.toContain("reports:write");
    await store.setMemberRole(org.id, "u", "admin");
    expect(await store.resolveScopes("u", org.id)).toContain("reports:read:all");
  });
});
