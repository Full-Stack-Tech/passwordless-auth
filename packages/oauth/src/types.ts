// SPDX-License-Identifier: AGPL-3.0-or-later

/** A configured OAuth provider. `googleOAuth()` / `githubOAuth()` build these;
 *  the engine drives the Authorization Code flow and hands the verified identity
 *  to core's `completeLogin`. */
export interface OAuthProvider {
  /** URL-safe slug, e.g. "google" | "github". Appears in the callback path. */
  id: string;
  authorizeUrl: string;
  tokenUrl: string;
  scope: string;
  clientId: string;
  clientSecret: string;
  /** The exact, pre-registered callback URL (must match the provider console). */
  redirectUri: string;
  /** Use PKCE (S256). Google: yes; GitHub OAuth Apps: no (unsupported). */
  pkce: boolean;
  /** Send an OIDC `nonce` on authorize and hand it back to `resolveIdentity`
   *  for id_token binding. Google: yes; GitHub: no (not OIDC). */
  nonce?: boolean;
  /** Value written to the `pl_last_method` UI hint on success. */
  lastMethod: "google" | "github";
  /** Extra query params for the authorize request (e.g. Google's prompt). */
  authorizeParams?: Record<string, string>;
  /** Turn a token response into a VERIFIED identity, or null to reject. The
   *  provider is responsible for confirming the email is provider-verified.
   *  `verify.nonce` is the exact nonce the engine sent on authorize (present
   *  only when `nonce` is enabled) — an OIDC provider must bind it to the
   *  id_token. */
  resolveIdentity(
    tokens: Record<string, unknown>,
    verify: { nonce?: string },
  ): Promise<{ email: string; providerAccountId: string } | null>;
}

export interface OAuthProviderConfig {
  clientId: string;
  clientSecret: string;
  /** The exact callback URL registered with the provider, e.g.
   *  `https://example.com/api/auth/oauth/google/callback`. */
  redirectUri: string;
}
