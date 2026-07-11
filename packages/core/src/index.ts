// SPDX-License-Identifier: AGPL-3.0-or-later
// @fullstacktechnyc/passwordless-core — public API.
// Consumers depend only on what's exported here.

export { createAuth } from "./auth.js";
export type { Auth } from "./auth.js";

export { AuthError } from "./types.js";
export type {
  AuthConfig,
  AuthErrorCode,
  AuthEvent,
  AuthEventType,
  AuthPlugin,
  CompleteLoginInput,
  CookieOptions,
  OAuthAccount,
  PluginContext,
  PluginRoute,
  PluginRouteContext,
  Credential,
  EmailAdapter,
  EmailMessage,
  Session,
  StorageAdapter,
  TotpSecret,
  User,
  Verification,
  VerificationType,
} from "./types.js";

// Low-level building blocks — for adapters and advanced/custom flows.
export { isEmailAllowed, isValidEmail } from "./allowlist.js";
export { parseCookies, serializeCookie } from "./cookies.js";
export {
  base64urlDecode,
  base64urlEncode,
  decryptString,
  deriveAesKey,
  encryptString,
  randomNumericCode,
  randomToken,
  sha256,
  timingSafeEqual,
} from "./crypto.js";
export { magicLinkEmail, otpEmail, newDeviceEmail } from "./emails.js";
export { createSession, destroySession, resolveSession } from "./session.js";
export { generateRecoveryCodes, redeemRecoveryCode, recoveryCodesRemaining } from "./recovery.js";