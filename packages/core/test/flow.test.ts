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
    secret: "test-secret-of-sufficient-length-1234",
    rpID: "example.com",
    rpName: "Example",
    origin: BASE,
    magicLink: { from: "auth@example.com" },
    allowedEmails: ["allowed@example.com"],
    ...overrides,
  });
  return { auth, storage, email };
}

// Minimal cookie jar so we can chain requests like a browser would.
function jar() {
  const store: Record<string, string> = {};
  return {
    absorb(res: Response) {
      for (const sc of res.headers.getSetCookie()) {
        const [pair] = sc.split(";");
        const eq = pair!.indexOf("=");
        const k = pair!.slice(0, eq);
        const v = pair!.slice(eq + 1);
        if (v === "") delete store[k!];
        else store[k!] = v;
      }
    },
    header() {
      return Object.entries(store).map(([k, v]) => `${k}=${v}`).join("; ");
    },
  };
}

function req(path: string, init: RequestInit & { cookie?: string } = {}) {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  if (init.cookie) headers.set("cookie", init.cookie);
  return new Request(BASE + path, { ...init, headers });
}

describe("magic link + email OTP 2FA", () => {
  test("full happy path issues an authenticated session only after OTP", async () => {
    const { auth, email } = makeAuth();
    const c = jar();

    // 1. request a magic link
    const start = await auth.handler(req("/api/auth/magic-link/start", {
      method: "POST",
      body: JSON.stringify({ email: "allowed@example.com" }),
    }));
    expect(start!.status).toBe(200);
    const linkMail = email.last!;
    expect(linkMail.to).toBe("allowed@example.com");
    const link = /(https:\/\/[^\s"]+magic-link\/verify[^\s"]*)/.exec(linkMail.text)![1]!;
    const linkUrl = new URL(link);

    // 2. click the link -> pending session + OTP emailed
    const verify = await auth.handler(req(linkUrl.pathname + linkUrl.search));
    expect(verify!.status).toBe(302);
    expect(verify!.headers.get("location")).toContain("auth=otp");
    c.absorb(verify!);

    // 3. session exists but MFA not yet satisfied
    const pending = await auth.handler(req("/api/auth/session", { cookie: c.header() }));
    const pendingBody = await pending!.json();
    expect(pendingBody).toMatchObject({ authenticated: false, mfaPending: true });

    // 4. read the OTP from the second email and submit it
    const code = /(\d[\d ]{4,}\d)/.exec(email.last!.subject)?.[1]?.replace(/\s/g, "")
      ?? /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", {
      method: "POST",
      cookie: c.header(),
      body: JSON.stringify({ code }),
    }));
    expect(otp!.status).toBe(200);
    c.absorb(otp!);

    // 5. now fully authenticated
    const me = await auth.handler(req("/api/auth/session", { cookie: c.header() }));
    const meBody = await me!.json();
    expect(meBody).toMatchObject({ authenticated: true, user: { email: "allowed@example.com" } });
    // Bootstrapped via magic link only — no passkey yet, so the UI should nudge.
    expect(meBody.user.hasPasskey).toBe(false);
  });

  test("resend issues a fresh OTP that satisfies MFA", async () => {
    const { auth, email } = makeAuth();
    const c = jar();
    await auth.handler(req("/api/auth/magic-link/start", {
      method: "POST",
      body: JSON.stringify({ email: "allowed@example.com" }),
    }));
    const link = /(https:\/\/[^\s"]+verify[^\s"]*)/.exec(email.last!.text)![1]!;
    const u = new URL(link);
    const verify = await auth.handler(req(u.pathname + u.search));
    c.absorb(verify!);
    const sentAfterLink = email.sent.length;

    // Resend -> a new code email goes out and the OTP cookie is refreshed.
    const resend = await auth.handler(req("/api/auth/otp/resend", {
      method: "POST",
      cookie: c.header(),
      body: "{}",
    }));
    expect(resend!.status).toBe(200);
    expect(email.sent.length).toBe(sentAfterLink + 1);
    c.absorb(resend!);

    // The freshly resent code completes 2FA.
    const code = /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", {
      method: "POST",
      cookie: c.header(),
      body: JSON.stringify({ code }),
    }));
    expect(otp!.status).toBe(200);
    c.absorb(otp!);
    const me = await auth.handler(req("/api/auth/session", { cookie: c.header() }));
    expect((await me!.json()).authenticated).toBe(true);
  });

  test("resend without a pending session is rejected", async () => {
    const { auth } = makeAuth();
    const bad = await auth.handler(req("/api/auth/otp/resend", { method: "POST", body: "{}" }));
    expect(bad!.status).toBe(400);
  });

  test("full login sets a JS-readable pl_last_method=email hint", async () => {
    const { auth, email } = makeAuth();
    const c = jar();
    await auth.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: "allowed@example.com" }) }));
    const u = new URL(/(https:\/\/[^\s"]+verify[^\s"]*)/.exec(email.last!.text)![1]!);
    const verify = await auth.handler(req(u.pathname + u.search));
    c.absorb(verify!);
    const code = /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", { method: "POST", cookie: c.header(), body: JSON.stringify({ code }) }));

    const hint = otp!.headers.getSetCookie().find((s) => s.startsWith("pl_last_method="));
    expect(hint).toContain("pl_last_method=email");
    // It's a UI hint the client script must read — so NOT HttpOnly.
    expect(hint!.toLowerCase()).not.toContain("httponly");
  });

  test("rememberLoginMethod:false omits the hint cookie", async () => {
    const { auth, email } = makeAuth({ rememberLoginMethod: false });
    const c = jar();
    await auth.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: "allowed@example.com" }) }));
    const u = new URL(/(https:\/\/[^\s"]+verify[^\s"]*)/.exec(email.last!.text)![1]!);
    const verify = await auth.handler(req(u.pathname + u.search));
    c.absorb(verify!);
    const code = /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", { method: "POST", cookie: c.header(), body: JSON.stringify({ code }) }));
    expect(otp!.headers.getSetCookie().some((s) => s.startsWith("pl_last_method="))).toBe(false);
  });

  test("wrong OTP is rejected and does not satisfy MFA", async () => {
    const { auth, email } = makeAuth();
    const c = jar();
    await auth.handler(req("/api/auth/magic-link/start", {
      method: "POST",
      body: JSON.stringify({ email: "allowed@example.com" }),
    }));
    const link = /(https:\/\/[^\s"]+verify[^\s"]*)/.exec(email.last!.text)![1]!;
    const u = new URL(link);
    const verify = await auth.handler(req(u.pathname + u.search));
    c.absorb(verify!);

    const bad = await auth.handler(req("/api/auth/otp/verify", {
      method: "POST",
      cookie: c.header(),
      body: JSON.stringify({ code: "000000" }),
    }));
    expect(bad!.status).toBe(400);

    const me = await auth.handler(req("/api/auth/session", { cookie: c.header() }));
    expect((await me!.json()).authenticated).toBe(false);
  });

  test("non-allowlisted email is denied at verify", async () => {
    const { auth, email } = makeAuth();
    // start returns ok (no enumeration) but sends nothing for disallowed email
    const start = await auth.handler(req("/api/auth/magic-link/start", {
      method: "POST",
      body: JSON.stringify({ email: "stranger@evil.com" }),
    }));
    expect(start!.status).toBe(200);
    expect(email.sent.length).toBe(0);
  });

  test("secondFactor:off logs in directly after the link", async () => {
    const { auth, email } = makeAuth({ secondFactor: "off" });
    const c = jar();
    await auth.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: "allowed@example.com" }) }));
    const link = /(https:\/\/[^\s"]+verify[^\s"]*)/.exec(email.last!.text)![1]!;
    const u = new URL(link);
    const verify = await auth.handler(req(u.pathname + u.search));
    expect(verify!.headers.get("location")).toContain("auth=ok");
    c.absorb(verify!);
    const me = await auth.handler(req("/api/auth/session", { cookie: c.header() }));
    expect((await me!.json()).authenticated).toBe(true);
  });
});
