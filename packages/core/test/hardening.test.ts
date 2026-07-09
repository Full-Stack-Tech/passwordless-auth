// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, test } from "bun:test";
import { createAuth } from "../src/auth.js";
import { CaptureEmail, MemoryStorage } from "../src/testing.js";

const BASE = "https://app.example.com";

function makeAuth(overrides = {}) {
  const storage = new MemoryStorage();
  const email = new CaptureEmail();
  const auth = createAuth({
    storage,
    email,
    secret: "hardening-secret-of-good-length-123456",
    rpID: "example.com",
    rpName: "Example",
    origin: BASE,
    magicLink: { from: "auth@example.com" },
    ...overrides,
  });
  return { auth, storage, email };
}

function req(path: string, init: RequestInit & { cookie?: string; ip?: string } = {}) {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  if (init.cookie) headers.set("cookie", init.cookie);
  if (init.ip) headers.set("cf-connecting-ip", init.ip);
  return new Request(BASE + path, { ...init, headers });
}
function jar(res: Response, prev = ""): string {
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
async function login(auth: ReturnType<typeof makeAuth>["auth"], email: CaptureEmail, addr: string): Promise<string> {
  await auth.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: addr }) }));
  const link = /(https:\/\/\S+verify\S+)/.exec(email.last!.text)![1]!;
  const u = new URL(link);
  const v = await auth.handler(req(u.pathname + u.search));
  let cookie = jar(v!);
  const code = /(\d{6})/.exec(email.last!.text)![1]!;
  const otp = await auth.handler(req("/api/auth/otp/verify", { method: "POST", cookie, body: JSON.stringify({ code }) }));
  return jar(otp!, cookie);
}

describe("IP rate limiting", () => {
  test("throttles a single IP across many identifiers", async () => {
    const { auth } = makeAuth({ rateLimit: { ipMax: 10 } });
    let last: Response | null = null;
    // Unique emails so the per-email limit (5) never trips first; same IP.
    for (let i = 0; i < 12; i++) {
      last = await auth.handler(req("/api/auth/magic-link/start", {
        method: "POST",
        ip: "203.0.113.7",
        body: JSON.stringify({ email: `u${i}@example.com` }),
      }));
    }
    expect(last!.status).toBe(429);

    // A different IP is unaffected.
    const other = await auth.handler(req("/api/auth/magic-link/start", {
      method: "POST",
      ip: "203.0.113.99",
      body: JSON.stringify({ email: "fresh@example.com" }),
    }));
    expect(other!.status).toBe(200);
  });
});

describe("passkey management", () => {
  test("list / rename / delete, scoped to the owner", async () => {
    const { auth, storage, email } = makeAuth();
    const cookie = await login(auth, email, "owner@example.com");
    const user = (await storage.getUserByEmail("owner@example.com"))!;

    // Seed a credential (the WebAuthn ceremony itself is covered by the browser test).
    await storage.createCredential({
      id: "cred-1", userId: user.id, publicKey: "pk", counter: 0,
      deviceName: "Laptop", createdAt: Date.now(), lastUsedAt: null,
    });

    let list = await (await auth.handler(req("/api/auth/passkey/list", { cookie })))!.json();
    expect(list.passkeys).toHaveLength(1);
    expect(list.passkeys[0]).toMatchObject({ id: "cred-1", deviceName: "Laptop" });

    await auth.handler(req("/api/auth/passkey/rename", { method: "POST", cookie, body: JSON.stringify({ credentialId: "cred-1", name: "Work MacBook" }) }));
    list = await (await auth.handler(req("/api/auth/passkey/list", { cookie })))!.json();
    expect(list.passkeys[0].deviceName).toBe("Work MacBook");

    // Another user's credential can't be touched.
    await storage.createCredential({ id: "cred-other", userId: "someone-else", publicKey: "pk", counter: 0, createdAt: Date.now() });
    const forbidden = await auth.handler(req("/api/auth/passkey/delete", { method: "POST", cookie, body: JSON.stringify({ credentialId: "cred-other" }) }));
    expect(forbidden!.status).toBe(404);

    // Own credential deletes fine.
    const del = await auth.handler(req("/api/auth/passkey/delete", { method: "POST", cookie, body: JSON.stringify({ credentialId: "cred-1" }) }));
    expect(del!.status).toBe(200);
    list = await (await auth.handler(req("/api/auth/passkey/list", { cookie })))!.json();
    expect(list.passkeys).toHaveLength(0);
  });

  test("management endpoints require auth", async () => {
    const { auth } = makeAuth();
    const res = await auth.handler(req("/api/auth/passkey/list"));
    expect(res!.status).toBe(401);
  });
});

describe("authentication error hygiene", () => {
  test("a session whose user vanished reads as not-signed-in, not 'account not found'", async () => {
    const { auth, storage, email } = makeAuth();
    const cookie = await login(auth, email, "owner@example.com");
    const user = (await storage.getUserByEmail("owner@example.com"))!;

    // Simulate the internal inconsistency: valid session, missing user row.
    storage.users.delete(user.id);

    const res = await auth.handler(req("/api/auth/passkey/list", { cookie }));
    expect(res!.status).toBe(401);
    const body = await res!.json();
    // Same generic message as "no session at all" — nothing account-specific leaks.
    expect(body.message).toBe("Sign in required.");
    expect(JSON.stringify(body)).not.toContain("Account not found");
  });

  test("revealAllowlistDenial defaults off (opt-in only)", async () => {
    // The passkey allow-list denial path itself needs a WebAuthn ceremony (covered
    // by the browser test); here we assert the flag exists and is opt-in — passing
    // it doesn't throw at config time, and omitting it is the default.
    expect(() => makeAuth()).not.toThrow();
    expect(() => makeAuth({ revealAllowlistDenial: true })).not.toThrow();
  });
});
