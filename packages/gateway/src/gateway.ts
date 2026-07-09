// SPDX-License-Identifier: AGPL-3.0-or-later
import { createAuth, isEmailAllowed, type Auth, type AuthConfig } from "@fullstacktechnyc/passwordless-core";
import { mintIdentityToken } from "./jwt.js";
import { renderLoginPage } from "./login-page.js";

// A passwordless forward-auth gateway. Sits behind Caddy/nginx/Traefik and
// answers their forward-auth subrequests: authenticated -> 200 + identity
// headers; not -> 302 to the login page. Same passkey/magic-link/OTP engine as
// everything else, just fronting whole services instead of one app.

export interface GatewayConfig extends AuthConfig {
  /** Parent domain shared by all protected subdomains, e.g. ".lab.example.com".
   *  The session cookie is scoped here so app.lab.example.com's forward-auth
   *  subrequest carries the cookie set at auth.lab.example.com. */
  cookieDomain: string;
  /** Path serving the login page. Default "/". */
  loginPath?: string;
  /** Path the reverse proxy calls to check auth. Default "/verify". */
  verifyPath?: string;
  appName?: string;
  accent?: string;
  /** Identity header names forwarded to backends on success. */
  headers?: { user?: string; email?: string; name?: string; token?: string };
  /** When set, also mint an HS256 identity JWT in the token header. */
  jwt?: { audience?: string; ttlSeconds?: number };
  /** Supplies the bundled browser login script (dist/login.js). */
  loginScript?: string | (() => string | Promise<string>);
}

export interface Gateway {
  handler(request: Request): Promise<Response>;
  auth: Auth;
}

export function createGateway(config: GatewayConfig): Gateway {
  const loginPath = config.loginPath ?? "/";
  const verifyPath = config.verifyPath ?? "/verify";
  const appName = config.appName ?? config.rpName;
  const accent = config.accent ?? "#0f172a";
  const h = {
    user: config.headers?.user ?? "Remote-User",
    email: config.headers?.email ?? "Remote-Email",
    name: config.headers?.name ?? "Remote-Name",
    token: config.headers?.token ?? "X-Auth-Token",
  };
  const primaryOrigin = Array.isArray(config.origin) ? config.origin[0]! : config.origin;

  const auth = createAuth({
    ...config,
    // Force the shared parent-domain cookie so forward-auth subrequests see it.
    cookie: { ...config.cookie, domain: config.cookieDomain, sameSite: "Lax", secure: true },
  });

  let cachedScript: string | null = typeof config.loginScript === "string" ? config.loginScript : null;
  async function loginScript(): Promise<string> {
    if (cachedScript != null) return cachedScript;
    const s = typeof config.loginScript === "function" ? await config.loginScript() : "";
    cachedScript = s;
    return s;
  }

  async function handleVerify(request: Request): Promise<Response> {
    const me = await auth.getSession(request);
    const authorized = me && isEmailAllowed(me.user.email, config.allowedEmails);

    if (authorized) {
      const headers = new Headers();
      headers.set(h.user, me.user.id);
      headers.set(h.email, me.user.email);
      if (me.user.displayName) headers.set(h.name, me.user.displayName);
      if (config.jwt) {
        const token = await mintIdentityToken(me.user, config.secret, {
          issuer: primaryOrigin,
          audience: config.jwt.audience,
          ttlSeconds: config.jwt.ttlSeconds ?? 300,
        });
        headers.set(h.token, token);
      }
      return new Response(null, { status: 200, headers });
    }

    // Not authenticated → send the browser to the login page, remembering where
    // it was headed. Reverse proxies relay this non-2xx response to the client.
    const original = originalUrl(request);
    const loc = new URL(loginPath, primaryOrigin);
    if (original) loc.searchParams.set("rd", original);
    return new Response(null, { status: 302, headers: { Location: loc.toString() } });
  }

  async function handler(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Auth API (magic-link / passkey / otp / session / logout).
    const apiRes = await auth.handler(request);
    if (apiRes) return apiRes;

    if (url.pathname === verifyPath) return handleVerify(request);

    if (url.pathname === "/_pa/login.js") {
      return new Response(await loginScript(), {
        headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "public, max-age=3600" },
      });
    }

    if (url.pathname === loginPath) {
      return new Response(
        renderLoginPage({ appName, accent, basePath: auth.config.basePath, returnDomain: config.cookieDomain }),
        { headers: { "content-type": "text/html; charset=utf-8" } },
      );
    }

    return new Response("Not found", { status: 404 });
  }

  return { handler, auth };
}

// Reconstruct the URL the user originally requested from reverse-proxy headers.
function originalUrl(request: Request): string | null {
  const proto = request.headers.get("x-forwarded-proto");
  const host = request.headers.get("x-forwarded-host") ?? request.headers.get("host");
  const uri = request.headers.get("x-forwarded-uri") ?? "/";
  if (!host) return null;
  return `${proto ?? "https"}://${host}${uri}`;
}