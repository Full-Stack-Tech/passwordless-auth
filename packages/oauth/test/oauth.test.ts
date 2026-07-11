// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, test } from "bun:test";
import { createAuth } from "@fullstacktechnyc/passwordless-core";
import { CaptureEmail, MemoryStorage } from "@fullstacktechnyc/passwordless-core/testing";
import { githubOAuth, googleOAuth, oauthPlugin } from "../src/index.js";

const BASE = "https://app.example.com";
const REDIRECT = `${BASE}/api/auth/oauth/google/callback`;

function makeAuth(overrides = {}) {
  const storage = new MemoryStorage();
  const email = new CaptureEmail();
  const auth = createAuth({
    storage,
    email,
    secret: "oauth-secret-of-good-length-1234567890",
    rpID: "example.com",
    rpName: "Example",
    origin: BASE,
    magicLink: { from: "auth@example.com" },
    allowedEmails: ["allowed@example.com"],
    plugins: [oauthPlugin({ providers: [googleOAuth({ clientId: "cid", clientSecret: "secret", redirectUri: REDIRECT })] })],
    ...overrides,
  });
  return { auth, storage, email };
}

function req(path: string, init: RequestInit & { cookie?: string } = {}) {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("cookie", init.cookie);
  return new Request(BASE + path, { ...init, headers });
}

function cookieFrom(res: Response, name: string): string | undefined {
  const sc = res.headers.getSetCookie().find((s) => s.startsWith(name + "="));
  if (!sc) return undefined;
  const pair = sc.split(";")[0]!;
  return pair.slice(pair.indexOf("=") + 1);
}

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

// Stand in for Google's token + userinfo endpoints.
function mockGoogle(userinfo: { sub?: string; email?: string; email_verified?: boolean }) {
  globalThis.fetch = (async (input: Request | string | URL) => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (u.includes("oauth2.googleapis.com/token")) {
      return new Response(JSON.stringify({ access_token: "at-123", token_type: "Bearer" }), { headers: { "content-type": "application/json" } });
    }
    if (u.includes("openidconnect.googleapis.com/v1/userinfo")) {
      return new Response(JSON.stringify(userinfo), { headers: { "content-type": "application/json" } });
    }
    throw new Error(`unexpected fetch: ${u}`);
  }) as typeof fetch;
}

describe("oauth engine (google)", () => {
  test("start redirects to Google with PKCE + state, and seals a cookie", async () => {
    const { auth } = makeAuth();
    const res = await auth.handler(req("/api/auth/oauth/google/start"));
    expect(res!.status).toBe(302);
    const loc = new URL(res!.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(loc.searchParams.get("client_id")).toBe("cid");
    expect(loc.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expect(loc.searchParams.get("code_challenge")).toBeTruthy();
    expect(loc.searchParams.get("state")).toBeTruthy();
    expect(cookieFrom(res!, "pl_oauth_google")).toBeTruthy();
  });

  test("full callback links the account and opens a session", async () => {
    const { auth, storage } = makeAuth();
    mockGoogle({ sub: "google-sub-1", email: "allowed@example.com", email_verified: true });

    const start = await auth.handler(req("/api/auth/oauth/google/start"));
    const state = new URL(start!.headers.get("location")!).searchParams.get("state")!;
    const stateCookie = `pl_oauth_google=${cookieFrom(start!, "pl_oauth_google")}`;

    const cb = await auth.handler(req(`/api/auth/oauth/google/callback?code=abc&state=${state}`, { cookie: stateCookie }));
    expect(cb!.status).toBe(302);
    expect(cb!.headers.get("location")).toContain("auth=ok");

    // Session cookie set → authenticated; identity linked.
    const session = cookieFrom(cb!, "pl_session");
    const me = await auth.handler(req("/api/auth/session", { cookie: `pl_session=${session}` }));
    expect(await me!.json()).toMatchObject({ authenticated: true, user: { email: "allowed@example.com" } });
    const link = await storage.getOAuthAccount!("google", "google-sub-1");
    expect(link?.userId).toBeTruthy();
    expect(cookieFrom(cb!, "pl_last_method")).toBe("google");
  });

  test("a wrong state is rejected (CSRF)", async () => {
    const { auth } = makeAuth();
    mockGoogle({ sub: "s", email: "allowed@example.com", email_verified: true });
    const start = await auth.handler(req("/api/auth/oauth/google/start"));
    const stateCookie = `pl_oauth_google=${cookieFrom(start!, "pl_oauth_google")}`;
    const cb = await auth.handler(req("/api/auth/oauth/google/callback?code=abc&state=TAMPERED", { cookie: stateCookie }));
    expect(cb!.headers.get("location")).toContain("auth=error");
  });

  test("an unverified provider email is refused", async () => {
    const { auth } = makeAuth();
    mockGoogle({ sub: "s", email: "allowed@example.com", email_verified: false });
    const start = await auth.handler(req("/api/auth/oauth/google/start"));
    const state = new URL(start!.headers.get("location")!).searchParams.get("state")!;
    const stateCookie = `pl_oauth_google=${cookieFrom(start!, "pl_oauth_google")}`;
    const cb = await auth.handler(req(`/api/auth/oauth/google/callback?code=abc&state=${state}`, { cookie: stateCookie }));
    expect(cb!.headers.get("location")).toContain("auth=error");
  });

  test("an allow-list-blocked email is denied even with a verified identity", async () => {
    const { auth } = makeAuth();
    mockGoogle({ sub: "s", email: "stranger@evil.com", email_verified: true });
    const start = await auth.handler(req("/api/auth/oauth/google/start"));
    const state = new URL(start!.headers.get("location")!).searchParams.get("state")!;
    const stateCookie = `pl_oauth_google=${cookieFrom(start!, "pl_oauth_google")}`;
    const cb = await auth.handler(req(`/api/auth/oauth/google/callback?code=abc&state=${state}`, { cookie: stateCookie }));
    expect(cb!.headers.get("location")).toContain("auth=denied");
  });
});

describe("oauth engine (github)", () => {
  const GH_REDIRECT = `${BASE}/api/auth/oauth/github/callback`;
  function makeGh() {
    const storage = new MemoryStorage();
    const auth = createAuth({
      storage,
      email: new CaptureEmail(),
      secret: "oauth-secret-of-good-length-1234567890",
      rpID: "example.com",
      rpName: "Example",
      origin: BASE,
      magicLink: { from: "auth@example.com" },
      allowedEmails: ["dev@example.com"],
      plugins: [oauthPlugin({ providers: [githubOAuth({ clientId: "cid", clientSecret: "secret", redirectUri: GH_REDIRECT })] })],
    });
    return { auth, storage };
  }
  function mockGitHub(user: { id?: number }, emails: Array<{ email: string; primary: boolean; verified: boolean }>) {
    globalThis.fetch = (async (input: Request | string | URL) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (u.includes("github.com/login/oauth/access_token")) {
        return new Response(JSON.stringify({ access_token: "gho_x" }), { headers: { "content-type": "application/json" } });
      }
      if (u.endsWith("api.github.com/user")) return new Response(JSON.stringify(user), { headers: { "content-type": "application/json" } });
      if (u.includes("api.github.com/user/emails")) return new Response(JSON.stringify(emails), { headers: { "content-type": "application/json" } });
      throw new Error(`unexpected fetch: ${u}`);
    }) as typeof fetch;
  }

  test("start has no PKCE (GitHub OAuth Apps don't support it)", async () => {
    const { auth } = makeGh();
    const res = await auth.handler(req("/api/auth/oauth/github/start"));
    const loc = new URL(res!.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe("https://github.com/login/oauth/authorize");
    expect(loc.searchParams.get("code_challenge")).toBeNull();
    expect(loc.searchParams.get("state")).toBeTruthy();
  });

  test("callback uses the primary verified email and user id", async () => {
    const { auth, storage } = makeGh();
    mockGitHub({ id: 424242 }, [
      { email: "alt@example.com", primary: false, verified: true },
      { email: "dev@example.com", primary: true, verified: true },
    ]);
    const start = await auth.handler(req("/api/auth/oauth/github/start"));
    const state = new URL(start!.headers.get("location")!).searchParams.get("state")!;
    const stateCookie = `pl_oauth_github=${cookieFrom(start!, "pl_oauth_github")}`;
    const cb = await auth.handler(req(`/api/auth/oauth/github/callback?code=abc&state=${state}`, { cookie: stateCookie }));
    expect(cb!.headers.get("location")).toContain("auth=ok");
    const me = await auth.handler(req("/api/auth/session", { cookie: `pl_session=${cookieFrom(cb!, "pl_session")}` }));
    expect(await me!.json()).toMatchObject({ authenticated: true, user: { email: "dev@example.com" } });
    expect((await storage.getOAuthAccount!("github", "424242"))?.userId).toBeTruthy();
  });

  test("no verified email → refused", async () => {
    const { auth } = makeGh();
    mockGitHub({ id: 1 }, [{ email: "dev@example.com", primary: true, verified: false }]);
    const start = await auth.handler(req("/api/auth/oauth/github/start"));
    const state = new URL(start!.headers.get("location")!).searchParams.get("state")!;
    const stateCookie = `pl_oauth_github=${cookieFrom(start!, "pl_oauth_github")}`;
    const cb = await auth.handler(req(`/api/auth/oauth/github/callback?code=abc&state=${state}`, { cookie: stateCookie }));
    expect(cb!.headers.get("location")).toContain("auth=error");
  });
});
