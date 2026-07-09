// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, test } from "bun:test";
import * as OTPAuth from "otpauth";
import { createAuth } from "../src/auth.js";
import { CaptureEmail, MemoryStorage } from "../src/testing.js";

const BASE = "https://app.example.com";

function makeAuth() {
  const storage = new MemoryStorage();
  const email = new CaptureEmail();
  const auth = createAuth({
    storage, email,
    secret: "hygiene-secret-of-good-length-1234567",
    rpID: "example.com", rpName: "Example", origin: BASE,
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
  for (const p of prev.split("; ").filter(Boolean)) { const i = p.indexOf("="); store[p.slice(0, i)] = p.slice(i + 1); }
  for (const sc of res.headers.getSetCookie()) {
    const [pair] = sc.split(";"); const i = pair!.indexOf("=");
    const k = pair!.slice(0, i); const v = pair!.slice(i + 1);
    if (v === "") delete store[k]; else store[k] = v;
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

describe("deleteExpired sweep (#7)", () => {
  test("purges expired sessions/verifications but keeps live ones", async () => {
    const { storage } = makeAuth();
    const now = Date.now();
    await storage.createSession({ id: "dead", userId: "u", expiresAt: now - 1000, createdAt: now - 2000, mfaSatisfied: true });
    await storage.createSession({ id: "live", userId: "u", expiresAt: now + 60_000, createdAt: now, mfaSatisfied: true });
    await storage.createVerification({ id: "vexp", identifier: "x", type: "magic_link", hash: "h", expiresAt: now - 1, attempts: 0, createdAt: now - 10 });

    await storage.deleteExpired(now);

    expect(await storage.getSession("dead")).toBeNull();
    expect(await storage.getSession("live")).not.toBeNull();
    expect(await storage.getVerification("vexp")).toBeNull();
  });
});

describe("TOTP secret encrypted at rest (#8)", () => {
  test("enroll stores ciphertext; verify decrypts and validates", async () => {
    const { auth, storage, email } = makeAuth();
    const cookie = await login(auth, email, "totp@example.com");
    const user = (await storage.getUserByEmail("totp@example.com"))!;

    const start = await auth.handler(req("/api/auth/totp/enroll/start", { method: "POST", cookie }));
    const { secret } = await start!.json();

    // Stored secret must NOT be the plaintext base32 — it's AES-GCM ciphertext.
    const stored = (await storage.getTotp(user.id))!;
    expect(stored.secret.startsWith("enc:")).toBe(true);
    expect(stored.secret).not.toContain(secret);

    // A code generated from the shown secret verifies (proves decrypt-on-verify).
    const code = new OTPAuth.TOTP({
      issuer: "Example", label: "totp@example.com", algorithm: "SHA1", digits: 6, period: 30,
      secret: OTPAuth.Secret.fromBase32(secret),
    }).generate();

    const verify = await auth.handler(req("/api/auth/totp/enroll/verify", { method: "POST", cookie, body: JSON.stringify({ code }) }));
    expect((await verify!.json()).ok).toBe(true);
    expect((await storage.getUserById(user.id))!.totpEnabled).toBe(true);
  });
});
