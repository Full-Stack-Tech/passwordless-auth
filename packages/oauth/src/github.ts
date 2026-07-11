// SPDX-License-Identifier: AGPL-3.0-or-later
import type { OAuthProvider, OAuthProviderConfig } from "./types.js";

// GitHub via OAuth 2.0 Authorization Code. GitHub OAuth Apps don't support PKCE,
// so the flow relies on the signed state cookie + client secret. We read the
// account id from /user and the PRIMARY, VERIFIED email from /user/emails —
// rejecting the sign-in if no verified email is available.
export function githubOAuth(cfg: OAuthProviderConfig): OAuthProvider {
  return {
    id: "github",
    authorizeUrl: "https://github.com/login/oauth/authorize",
    tokenUrl: "https://github.com/login/oauth/access_token",
    scope: "read:user user:email",
    clientId: cfg.clientId,
    clientSecret: cfg.clientSecret,
    redirectUri: cfg.redirectUri,
    pkce: false,
    lastMethod: "github",
    async resolveIdentity(tokens) {
      const accessToken = tokens.access_token;
      if (typeof accessToken !== "string") return null;
      const headers = {
        authorization: `Bearer ${accessToken}`,
        accept: "application/vnd.github+json",
        "user-agent": "passwordless-auth",
      };
      const [userRes, emailRes] = await Promise.all([
        fetch("https://api.github.com/user", { headers }),
        fetch("https://api.github.com/user/emails", { headers }),
      ]);
      if (!userRes.ok || !emailRes.ok) return null;
      const user = (await userRes.json()) as { id?: number };
      const emails = (await emailRes.json()) as Array<{ email: string; primary: boolean; verified: boolean }>;
      const chosen = emails.find((e) => e.primary && e.verified) ?? emails.find((e) => e.verified);
      if (!user.id || !chosen) return null;
      return { email: chosen.email, providerAccountId: String(user.id) };
    },
  };
}
