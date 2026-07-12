// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  decryptString,
  deriveAesKey,
  encryptString,
  parseCookies,
  randomToken,
  serializeCookie,
  type AuthPlugin,
  type PluginContext,
  type PluginRouteContext,
} from "@fullstacktechnyc/passwordless-core";
import type { OAuthProvider } from "./types.js";

// The OAuth Authorization Code engine. Dependency-free: `fetch` for the provider
// calls, WebCrypto for PKCE, and core's AES-GCM helpers to seal the flow state in
// a cookie. Every account-touching step goes through `plugin.completeLogin`, so
// this file only handles the OAuth *protocol* — no sessions/cookies/audit here.

interface FlowState {
  p: string; // provider id
  s: string; // CSRF state
  v?: string; // PKCE code_verifier
  n?: string; // OIDC nonce (id_token binding)
  r?: string; // same-origin returnTo path
}

const STATE_TTL_SECONDS = 600;
const stateCookieName = (providerId: string) => `pl_oauth_${providerId}`;

/** Build the OAuth plugin from one or more providers. Register it via
 *  `createAuth({ plugins: [oauthPlugin({ providers: [...] })] })`. */
export function oauthPlugin(opts: { providers: OAuthProvider[] }): AuthPlugin {
  const byId = new Map(opts.providers.map((p) => [p.id, p]));
  return {
    name: "oauth",
    routes: [
      { method: "GET", path: "/oauth/:provider/start", handler: (ctx) => handleStart(byId, ctx) },
      { method: "GET", path: "/oauth/:provider/callback", handler: (ctx) => handleCallback(byId, ctx) },
    ],
  };
}

async function handleStart(byId: Map<string, OAuthProvider>, ctx: PluginRouteContext): Promise<Response> {
  const provider = byId.get(ctx.params.provider ?? "");
  if (!provider) return errorRedirect(ctx.plugin, "error");

  const state = randomToken(16);
  const verifier = provider.pkce ? randomToken(32) : undefined;
  const nonce = provider.nonce ? randomToken(16) : undefined;
  const returnTo = safeReturnTo(ctx.url.searchParams.get("returnTo"));
  const sealed = await seal(ctx.plugin.secret, { p: provider.id, s: state, v: verifier, n: nonce, r: returnTo });

  const authorize = new URL(provider.authorizeUrl);
  authorize.searchParams.set("client_id", provider.clientId);
  authorize.searchParams.set("redirect_uri", provider.redirectUri);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("scope", provider.scope);
  authorize.searchParams.set("state", state);
  if (nonce) authorize.searchParams.set("nonce", nonce);
  if (verifier) {
    authorize.searchParams.set("code_challenge", await pkceChallenge(verifier));
    authorize.searchParams.set("code_challenge_method", "S256");
  }
  for (const [k, v] of Object.entries(provider.authorizeParams ?? {})) authorize.searchParams.set(k, v);

  const headers = new Headers();
  headers.append("Set-Cookie", serializeCookie(stateCookieName(provider.id), sealed, cookieOpts(STATE_TTL_SECONDS)));
  headers.set("Location", authorize.toString());
  return new Response(null, { status: 302, headers });
}

async function handleCallback(byId: Map<string, OAuthProvider>, ctx: PluginRouteContext): Promise<Response> {
  const provider = byId.get(ctx.params.provider ?? "");
  if (!provider) return errorRedirect(ctx.plugin, "error");

  // Always clear the state cookie on the way out.
  const clear = new Headers();
  clear.append("Set-Cookie", serializeCookie(stateCookieName(provider.id), "", cookieOpts(0)));

  const raw = parseCookies(ctx.request.headers.get("cookie"))[stateCookieName(provider.id)];
  if (ctx.url.searchParams.get("error") || !raw) {
    return errorRedirect(ctx.plugin, ctx.url.searchParams.get("error") ? "denied" : "error", clear);
  }

  let flow: FlowState;
  try {
    flow = await unseal(ctx.plugin.secret, raw);
  } catch {
    return errorRedirect(ctx.plugin, "error", clear);
  }

  const code = ctx.url.searchParams.get("code");
  const state = ctx.url.searchParams.get("state");
  // Constant-ish CSRF check: state must match the sealed value for this provider.
  if (!code || !state || state !== flow.s || flow.p !== provider.id) {
    return errorRedirect(ctx.plugin, "error", clear);
  }

  let tokens: Record<string, unknown>;
  try {
    tokens = await exchangeCode(provider, code, flow.v);
  } catch {
    return errorRedirect(ctx.plugin, "error", clear);
  }

  const identity = await provider.resolveIdentity(tokens, { nonce: flow.n });
  if (!identity || !identity.email) return errorRedirect(ctx.plugin, "error", clear);

  return ctx.plugin.completeLogin({
    email: identity.email,
    request: ctx.request,
    method: `oauth:${provider.id}`,
    lastMethod: provider.lastMethod,
    oauth: { provider: provider.id, providerAccountId: identity.providerAccountId },
    redirectTo: flow.r ? ctx.plugin.origin + flow.r : undefined,
    headers: clear, // clears state cookie alongside the session cookie core sets
  });
}

async function exchangeCode(provider: OAuthProvider, code: string, verifier?: string): Promise<Record<string, unknown>> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    client_id: provider.clientId,
    client_secret: provider.clientSecret,
    redirect_uri: provider.redirectUri,
  });
  if (verifier) body.set("code_verifier", verifier);
  const res = await fetch(provider.tokenUrl, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: body.toString(),
  });
  if (!res.ok) throw new Error(`token exchange failed (${res.status})`);
  return (await res.json()) as Record<string, unknown>;
}

// ---- helpers ----------------------------------------------------------------

function cookieOpts(maxAge: number) {
  // Lax so the cookie survives the top-level GET redirect back from the provider.
  return { path: "/", httpOnly: true, sameSite: "Lax" as const, secure: true, maxAge };
}

// Reject anything that isn't a same-origin relative path (open-redirect guard).
function safeReturnTo(v: string | null): string | undefined {
  if (!v || !v.startsWith("/") || v.startsWith("//")) return undefined;
  return v;
}

function errorRedirect(plugin: PluginContext, kind: "error" | "denied", headers = new Headers()): Response {
  headers.set("Location", `${plugin.origin}/?auth=${kind}`);
  return new Response(null, { status: 302, headers });
}

async function seal(secret: string, obj: FlowState): Promise<string> {
  const key = await deriveAesKey(`${secret}|oauth-state`);
  return encryptString(key, JSON.stringify(obj));
}
async function unseal(secret: string, sealed: string): Promise<FlowState> {
  const key = await deriveAesKey(`${secret}|oauth-state`);
  return JSON.parse(await decryptString(key, sealed)) as FlowState;
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

function base64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
