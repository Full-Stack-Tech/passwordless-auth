// SPDX-License-Identifier: AGPL-3.0-or-later
import type { OAuthProvider, OAuthProviderConfig } from "./types.js";
import { verifyIdToken } from "./jwt.js";

// Google via OpenID Connect: Authorization Code + PKCE (S256) + nonce. We take
// the identity from the `id_token`, verifying its RS256 signature against
// Google's JWKS and checking iss / aud / exp / nonce — so the identity is
// cryptographically bound to THIS flow, not just to a TLS channel. We require
// `email_verified === true` before trusting the address for auto-linking.
const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"];
const GOOGLE_JWKS_URI = "https://www.googleapis.com/oauth2/v3/certs";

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
    nonce: true,
    lastMethod: "google",
    authorizeParams: { access_type: "online", prompt: "select_account" },
    async resolveIdentity(tokens, verify) {
      const idToken = tokens.id_token;
      if (typeof idToken !== "string") return null;
      const claims = await verifyIdToken(idToken, {
        jwksUri: GOOGLE_JWKS_URI,
        issuers: GOOGLE_ISSUERS,
        audience: cfg.clientId,
        nonce: verify.nonce,
      });
      if (!claims) return null;
      // Only trust a provider-verified email — this is what makes auto-linking safe.
      if (typeof claims.email !== "string" || claims.email_verified !== true) return null;
      return { email: claims.email, providerAccountId: claims.sub };
    },
  };
}
