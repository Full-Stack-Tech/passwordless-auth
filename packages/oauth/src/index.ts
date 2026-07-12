// SPDX-License-Identifier: AGPL-3.0-or-later
export { oauthPlugin } from "./oauth.js";
export { googleOAuth } from "./google.js";
export { githubOAuth } from "./github.js";
export { verifyIdToken } from "./jwt.js";
export type { IdTokenClaims, VerifyIdTokenOptions } from "./jwt.js";
export type { OAuthProvider, OAuthProviderConfig } from "./types.js";
