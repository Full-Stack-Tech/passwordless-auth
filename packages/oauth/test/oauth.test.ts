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

// ---- RS256 id_token test signer ---------------------------------------------
// Google returns a signed id_token and publishes its public key at a JWKS URL.
// We mint an RSA keypair per test, sign a JWT, and serve the matching JWKS so
// the provider's real signature + claim checks run end-to-end. Each keypair gets
// a fresh `kid` — the JWKS cache is process-global and keyed by URL, so a stable
// kid would let one test's key mask the next (and exercises key rotation).
let kidCounter = 0;

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlJson(obj: unknown): string {
  return b64url(new TextEncoder().encode(JSON.stringify(obj)));
}

async function signIdToken(privateKey: CryptoKey, kid: string, claims: Record<string, unknown>): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload = { iss: "https://accounts.google.com", aud: "cid", iat: now, exp: now + 3600, ...claims };
  const signingInput = `${b64urlJson({ alg: "RS256", typ: "JWT", kid })}.${b64urlJson(payload)}`;
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${b64url(new Uint8Array(sig))}`;
}

// Stand in for Google's token + JWKS endpoints. `claims` are merged into the
// signed id_token (e.g. nonce, sub, email, email_verified). Pass a `tamper`
// hook to corrupt the returned id_token and exercise signature rejection.
async function mockGoogle(
  claims: Record<string, unknown>,
  opts: { tamperToken?: (t: string) => string } = {},
) {
  const kid = `test-key-${++kidCounter}`;
  const kp = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const jwks = { keys: [{ ...jwk, kid, use: "sig", alg: "RS256" }] };

  globalThis.fetch = (async (input: Request | string | URL) => {
    const u = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (u.includes("oauth2.googleapis.com/token")) {
      let idToken = await signIdToken(kp.privateKey, kid, claims);
      if (opts.tamperToken) idToken = opts.tamperToken(idToken);
      return new Response(JSON.stringify({ access_token: "at-123", id_token: idToken, token_type: "Bearer" }), {
        headers: { "content-type": "application/json" },
      });
    }
    if (u.includes("googleapis.com/oauth2/v3/certs")) {
      return new Response(JSON.stringify(jwks), { headers: { "content-type": "application/json" } });
    }
    throw new Error(`unexpected fetch: ${u}`);
  }) as typeof fetch;
}

// Run the full start→callback flow and return the callback response. The nonce
// the provider sent on authorize is echoed into the signed id_token so the
// binding check passes (unless the test overrides `nonce` in `claims`).
async function runGoogleFlow(
  auth: ReturnType<typeof makeAuth>["auth"],
  claims: Record<string, unknown>,
  opts: { tamperToken?: (t: string) => string; overrideNonce?: string | null } = {},
): Promise<Response> {
  // First mock without a bound nonce so we can read the sent nonce from authorize.
  await mockGoogle({});
  const start = await auth.handler(req("/api/auth/oauth/google/start"));
  const loc = new URL(start!.headers.get("location")!);
  const state = loc.searchParams.get("state")!;
  const sentNonce = loc.searchParams.get("nonce")!;
  const stateCookie = `pl_oauth_google=${cookieFrom(start!, "pl_oauth_google")}`;

  const nonce = opts.overrideNonce === undefined ? sentNonce : opts.overrideNonce;
  await mockGoogle({ ...(nonce === null ? {} : { nonce }), ...claims }, { tamperToken: opts.tamperToken });
  return (await auth.handler(req(`/api/auth/oauth/google/callback?code=abc&state=${state}`, { cookie: stateCookie })))!;
}

describe("oauth engine (google)", () => {
  test("start redirects to Google with PKCE + nonce + state, and seals a cookie", async () => {
    const { auth } = makeAuth();
    const res = await auth.handler(req("/api/auth/oauth/google/start"));
    expect(res!.status).toBe(302);
    const loc = new URL(res!.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
    expect(loc.searchParams.get("client_id")).toBe("cid");
    expect(loc.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expect(loc.searchParams.get("code_challenge")).toBeTruthy();
    expect(loc.searchParams.get("nonce")).toBeTruthy();
    expect(loc.searchParams.get("state")).toBeTruthy();
    expect(cookieFrom(res!, "pl_oauth_google")).toBeTruthy();
  });

  test("full callback verifies the id_token, links the account, and opens a session", async () => {
    const { auth, storage } = makeAuth();
    const cb = await runGoogleFlow(auth, { sub: "google-sub-1", email: "allowed@example.com", email_verified: true });
    expect(cb.status).toBe(302);
    expect(cb.headers.get("location")).toContain("auth=ok");

    // Session cookie set → authenticated; identity linked.
    const session = cookieFrom(cb, "pl_session");
    const me = await auth.handler(req("/api/auth/session", { cookie: `pl_session=${session}` }));
    expect(await me!.json()).toMatchObject({ authenticated: true, user: { email: "allowed@example.com" } });
    const link = await storage.getOAuthAccount!("google", "google-sub-1");
    expect(link?.userId).toBeTruthy();
    expect(cookieFrom(cb, "pl_last_method")).toBe("google");
  });

  test("a wrong state is rejected (CSRF)", async () => {
    const { auth } = makeAuth();
    await mockGoogle({ sub: "s", email: "allowed@example.com", email_verified: true });
    const start = await auth.handler(req("/api/auth/oauth/google/start"));
    const stateCookie = `pl_oauth_google=${cookieFrom(start!, "pl_oauth_google")}`;
    const cb = await auth.handler(req("/api/auth/oauth/google/callback?code=abc&state=TAMPERED", { cookie: stateCookie }));
    expect(cb!.headers.get("location")).toContain("auth=error");
  });

  test("a mismatched id_token nonce is rejected (replay/binding)", async () => {
    const { auth } = makeAuth();
    const cb = await runGoogleFlow(
      auth,
      { sub: "s", email: "allowed@example.com", email_verified: true },
      { overrideNonce: "not-the-sent-nonce" },
    );
    expect(cb.headers.get("location")).toContain("auth=error");
  });

  test("a missing id_token nonce is rejected", async () => {
    const { auth } = makeAuth();
    const cb = await runGoogleFlow(
      auth,
      { sub: "s", email: "allowed@example.com", email_verified: true },
      { overrideNonce: null },
    );
    expect(cb.headers.get("location")).toContain("auth=error");
  });

  test("a bad id_token signature is rejected", async () => {
    const { auth } = makeAuth();
    // Flip the FIRST char of the signature segment so it no longer verifies.
    // (Not the last char: base64url's final char of a 256-byte signature carries
    // only 2 significant bits — its low 4 bits are padding that atob discards, so
    // A↔B there decodes to the same byte and wouldn't actually change the signature.)
    const cb = await runGoogleFlow(
      auth,
      { sub: "s", email: "allowed@example.com", email_verified: true },
      {
        tamperToken: (t) => {
          const parts = t.split(".");
          const sig = parts[2]!;
          parts[2] = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
          return parts.join(".");
        },
      },
    );
    expect(cb.headers.get("location")).toContain("auth=error");
  });

  test("an unverified provider email is refused", async () => {
    const { auth } = makeAuth();
    const cb = await runGoogleFlow(auth, { sub: "s", email: "allowed@example.com", email_verified: false });
    expect(cb.headers.get("location")).toContain("auth=error");
  });

  test("an allow-list-blocked email is denied even with a verified identity", async () => {
    const { auth } = makeAuth();
    const cb = await runGoogleFlow(auth, { sub: "s", email: "stranger@evil.com", email_verified: true });
    expect(cb.headers.get("location")).toContain("auth=denied");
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
