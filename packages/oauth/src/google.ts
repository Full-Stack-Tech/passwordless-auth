// SPDX-License-Identifier: AGPL-3.0-or-later
import type { OAuthProvider, OAuthProviderConfig } from "./types.js";

// Google via OpenID Connect. We use Authorization Code + PKCE, then read the
// verified identity from the UserInfo endpoint with the access token — which the
// token endpoint returned directly over TLS in exchange for our code + secret, so
// no separate id_token signature check is needed. We require `email_verified`.
export function googleOAuth(cfg: OAuthProviderConfig): OAuthProvider {
  return {
    id: "google",
    authorizeUrl: "https://accounts.google.com/o/oauth2/v2/auth",
    tokenUrl: "https://oauth2.googleapis.com/token",
    scope: "openid email profile",
    clientId: cfg.clientId,
    clientSecret: cfg.clientSecret,
    redirectUri: cfg.redirectUri,
    pkce: true,
    lastMethod: "google",
    authorizeParams: { access_type: "online", prompt: "select_account" },
    async resolveIdentity(tokens) {
      const accessToken = tokens.access_token;
      if (typeof accessToken !== "string") return null;
      const res = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        headers: { authorization: `Bearer ${accessToken}` },
      });
      if (!res.ok) return null;
      const info = (await res.json()) as { sub?: string; email?: string; email_verified?: boolean };
      // Only trust a provider-verified email — this is what makes auto-linking safe.
      if (!info.sub || !info.email || info.email_verified !== true) return null;
      return { email: info.email, providerAccountId: info.sub };
    },
  };
}
