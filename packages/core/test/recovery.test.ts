// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, test } from "bun:test";
import { createAuth } from "../src/auth.js";
import { CaptureEmail, MemoryStorage } from "../src/testing.js";

const BASE = "https://app.example.com";

function makeAuth() {
  const storage = new MemoryStorage();
  const email = new CaptureEmail();
  const auth = createAuth({
    storage,
    email,
    secret: "recovery-secret-of-good-length-123456",
    rpID: "example.com",
    rpName: "Example",
    origin: BASE,
    magicLink: { from: "auth@example.com" },
  });
  return { auth, storage, email };
}

function req(path: string, init: RequestInit & { cookie?: string } = {}) {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  if (init.cookie) headers.set("cookie", init.cookie);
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

describe("account recovery codes", () => {
  test("generate → redeem grants a session; codes are single-use", async () => {
    const { auth, email } = makeAuth();
    const cookie = await login(auth, email, "user@example.com");

    const gen = await auth.handler(req("/api/auth/recovery/generate", { method: "POST", cookie }));
    const { codes } = await gen!.json();
    expect(codes).toHaveLength(10);
    expect(codes[0]).toMatch(/^[A-Z0-9]{5}-[A-Z0-9]{5}$/);

    // Redeem from a fresh (logged-out) client.
    const redeem = await auth.handler(req("/api/auth/recovery/redeem", {
      method: "POST",
      body: JSON.stringify({ email: "user@example.com", code: codes[0] }),
    }));
    expect(redeem!.status).toBe(200);
    expect((await redeem!.json()).remaining).toBe(9);
    const recoveredCookie = jar(redeem!);

    // That session is fully authenticated (recovery bypasses 2FA by design).
    const me = await auth.handler(req("/api/auth/session", { cookie: recoveredCookie }));
    expect((await me!.json()).authenticated).toBe(true);

    // The same code can't be used twice.
    const reuse = await auth.handler(req("/api/auth/recovery/redeem", {
      method: "POST",
      body: JSON.stringify({ email: "user@example.com", code: codes[0] }),
    }));
    expect(reuse!.status).toBe(400);
  });

  test("wrong code and unknown email both fail generically", async () => {
    const { auth, email } = makeAuth();
    const cookie = await login(auth, email, "user@example.com");
    await auth.handler(req("/api/auth/recovery/generate", { method: "POST", cookie }));

    const bad = await auth.handler(req("/api/auth/recovery/redeem", {
      method: "POST",
      body: JSON.stringify({ email: "user@example.com", code: "AAAAA-BBBBB" }),
    }));
    expect(bad!.status).toBe(400);

    const nouser = await auth.handler(req("/api/auth/recovery/redeem", {
      method: "POST",
      body: JSON.stringify({ email: "ghost@example.com", code: "AAAAA-BBBBB" }),
    }));
    expect(nouser!.status).toBe(400);
  });
});

describe("logout-all", () => {
  test("revokes every session for the user", async () => {
    const { auth, email } = makeAuth();
    const cookieA = await login(auth, email, "multi@example.com");
    const cookieB = await login(auth, email, "multi@example.com"); // second device

    const out = await auth.handler(req("/api/auth/logout-all", { method: "POST", cookie: cookieB }));
    expect(out!.status).toBe(200);

    // Session A (a different device) is now dead too.
    const meA = await auth.handler(req("/api/auth/session", { cookie: cookieA }));
    expect((await meA!.json()).authenticated).toBe(false);
  });
});
