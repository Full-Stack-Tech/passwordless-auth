import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { createAuth } from "@fullstacktechnyc/passwordless-core";
import { CaptureEmail } from "@fullstacktechnyc/passwordless-core/testing";
import { createSqlStorage, sqliteDriver } from "../src/index.js";

// Exercises the full auth flow against a REAL SQLite database through the SQL
// storage adapter — proving the adapter satisfies StorageAdapter behaviorally,
// not just structurally. bun:sqlite here; node:sqlite uses the identical driver.

const BASE = "https://app.example.com";

async function setup() {
  const db = new Database(":memory:");
  const storage = createSqlStorage(sqliteDriver(db));
  await storage.migrate();
  const email = new CaptureEmail();
  const auth = createAuth({
    storage,
    email,
    secret: "integration-secret-1234567890",
    rpID: "example.com",
    rpName: "Example",
    origin: BASE,
    magicLink: { from: "auth@example.com" },
  });
  return { auth, storage, email, db };
}

function req(path: string, init: RequestInit & { cookie?: string } = {}) {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  if (init.cookie) headers.set("cookie", init.cookie);
  return new Request(BASE + path, { ...init, headers });
}

function cookiesFrom(res: Response, prev = ""): string {
  const store: Record<string, string> = {};
  for (const p of prev.split("; ").filter(Boolean)) {
    const i = p.indexOf("=");
    store[p.slice(0, i)] = p.slice(i + 1);
  }
  for (const sc of res.headers.getSetCookie()) {
    const [pair] = sc.split(";");
    const i = pair!.indexOf("=");
    const k = pair!.slice(0, i);
    const v = pair!.slice(i + 1);
    if (v === "") delete store[k];
    else store[k] = v;
  }
  return Object.entries(store).map(([k, v]) => `${k}=${v}`).join("; ");
}

describe("SQL storage — full flow", () => {
  test("magic link + OTP persists a user and an authenticated session", async () => {
    const { auth, email, storage } = await setup();

    await auth.handler(req("/api/auth/magic-link/start", {
      method: "POST",
      body: JSON.stringify({ email: "person@example.com" }),
    }));
    const link = /(https:\/\/\S+verify\S+)/.exec(email.last!.text)![1]!;
    const u = new URL(link);

    const verify = await auth.handler(req(u.pathname + u.search));
    let cookie = cookiesFrom(verify!);

    const code = /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", {
      method: "POST",
      cookie,
      body: JSON.stringify({ code }),
    }));
    expect(otp!.status).toBe(200);
    cookie = cookiesFrom(otp!, cookie);

    const me = await auth.handler(req("/api/auth/session", { cookie }));
    expect(await me!.json()).toMatchObject({ authenticated: true, user: { email: "person@example.com" } });

    // The user was actually written to SQLite.
    const stored = await storage.getUserByEmail("person@example.com");
    expect(stored?.emailVerified).toBe(true);

    // Logout revokes the session server-side.
    const out = await auth.handler(req("/api/auth/logout", { method: "POST", cookie }));
    cookie = cookiesFrom(out!, cookie);
    const after = await auth.handler(req("/api/auth/session", { cookie }));
    expect((await after!.json()).authenticated).toBe(false);
  });

  test("audit events persist to SQLite and are queryable + prunable", async () => {
    const { auth, email, storage } = await setup();

    // Full login (magic link + OTP) records a login event through the SQL adapter.
    await auth.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: "auditor@example.com" }) }));
    const u = new URL(/(https:\/\/\S+verify\S+)/.exec(email.last!.text)![1]!);
    const verify = await auth.handler(req(u.pathname + u.search));
    const cookie = cookiesFrom(verify!);
    const code = /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", { method: "POST", cookie, body: JSON.stringify({ code }) }));

    const audit = await auth.handler(req("/api/auth/audit", { cookie: cookiesFrom(otp!, cookie) }));
    const { events } = await audit!.json();
    expect(events.some((e: any) => e.type === "login" && e.detail?.method === "email_otp")).toBe(true);

    // Direct adapter round-trip: list returns the row, prune removes it.
    const user = (await storage.getUserByEmail("auditor@example.com"))!;
    const listed = await storage.listAuthEvents!(user.id);
    expect(listed.length).toBeGreaterThan(0);
    await storage.deleteAuthEventsBefore!(Date.now() + 1);
    expect((await storage.listAuthEvents!(user.id)).length).toBe(0);
  });

  test("oauth account links persist, resolve, and unlink", async () => {
    const { storage } = await setup();
    const user = await storage.createUser({ id: "u-oauth", email: "oauth@example.com", emailVerified: true, totpEnabled: false });

    await storage.linkOAuthAccount!({ provider: "google", providerAccountId: "sub-1", userId: user.id, createdAt: Date.now() });
    expect((await storage.getOAuthAccount!("google", "sub-1"))?.userId).toBe(user.id);
    expect((await storage.getOAuthAccountsByUser!(user.id)).map((a) => a.provider)).toEqual(["google"]);

    // Re-linking the same identity is idempotent (composite PK upsert).
    await storage.linkOAuthAccount!({ provider: "google", providerAccountId: "sub-1", userId: user.id, createdAt: Date.now() });
    expect((await storage.getOAuthAccountsByUser!(user.id)).length).toBe(1);

    await storage.unlinkOAuthAccount!("google", "sub-1");
    expect(await storage.getOAuthAccount!("google", "sub-1")).toBeNull();
  });

  test("rate limiting trips after the configured max", async () => {
    const { auth } = await setup();
    let last: Response | null = null;
    for (let i = 0; i < 7; i++) {
      last = await auth.handler(req("/api/auth/magic-link/start", {
        method: "POST",
        body: JSON.stringify({ email: "spammer@example.com" }),
      }));
    }
    expect(last!.status).toBe(429);
  });
});
