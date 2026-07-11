// SPDX-License-Identifier: AGPL-3.0-or-later
// Public type surface for @fullstacktechnyc/passwordless-core.
//
// These interfaces ARE the product's stable contract. Consumers (React adapter,
// gateway, framework glue, host apps like Archeon) depend only on these — never
// on @simplewebauthn or otpauth directly. That boundary is what keeps the
// underlying engine swappable and keeps us sovereign: we can replace any
// dependency without breaking a single consumer.

// ---- Domain entities -------------------------------------------------------

export interface User {
  id: string;
  email: string;
  emailVerified: boolean;
  displayName?: string | null;
  /** Whether the user has completed TOTP enrollment (authenticator-app 2FA). */
  totpEnabled: boolean;
  createdAt: number; // unix ms
}

/** A registered WebAuthn credential (passkey). */
export interface Credential {
  /** base64url credential ID — the primary key. */
  id: string;
  userId: string;
  /** base64url-encoded COSE public key. */
  publicKey: string;
  /** Signature counter for clone detection. */
  counter: number;
  transports?: string[];
  deviceName?: string | null;
  createdAt: number;
  lastUsedAt?: number | null;
}

export interface Session {
  /** Opaque, unguessable session id (also the lookup key). Stored hashed. */
  id: string;
  userId: string;
  expiresAt: number; // unix ms
  createdAt: number;
  /** True once any required second factor has been satisfied this session. */
  mfaSatisfied: boolean;
  ip?: string | null;
  userAgent?: string | null;
}

/** Short-lived challenge/verification record: magic-link tokens, email OTPs,
 *  and in-flight WebAuthn ceremony challenges all use this table. */
export interface Verification {
  id: string;
  /** email for magic-link/OTP; user id or session-bound id for WebAuthn. */
  identifier: string;
  type: VerificationType;
  /** SHA-256 hash of the secret (link token / OTP / challenge). Never store raw. */
  hash: string;
  expiresAt: number;
  attempts: number;
  createdAt: number;
  /** Optional JSON blob (e.g. pending WebAuthn ceremony options). */
  data?: string | null;
}

export type VerificationType =
  | "magic_link"
  | "email_otp"
  | "webauthn_registration"
  | "webauthn_authentication";

/** Kinds of security-relevant events recorded in the audit log. */
export type AuthEventType =
  | "login"
  | "login_failed"
  | "logout"
  | "logout_all"
  | "new_device"
  | "passkey_added"
  | "passkey_removed"
  | "passkey_renamed"
  | "totp_enabled"
  | "recovery_generated"
  | "recovery_redeemed"
  | "oauth_linked";

/** An append-only audit-log entry. `detail` is small structured context
 *  (e.g. `{ method: "passkey" }`); never store secrets or codes here. */
export interface AuthEvent {
  id: string;
  /** The subject user, or null for events with no resolved account. */
  userId: string | null;
  type: AuthEventType;
  detail?: Record<string, unknown> | null;
  ip?: string | null;
  userAgent?: string | null;
  createdAt: number; // unix ms
}

/** TOTP enrollment secret + recovery codes for a user. */
export interface TotpSecret {
  userId: string;
  /** base32 secret (as consumed by authenticator apps). */
  secret: string;
  verified: boolean;
  /** SHA-256 hashes of single-use recovery codes. */
  recoveryCodes: string[];
  createdAt: number;
}

// ---- Storage adapter -------------------------------------------------------

/** The single interface every storage backend implements (D1, SQLite,
 *  Postgres, KV, in-memory). All methods are async and side-effecting. */
export interface StorageAdapter {
  // users
  createUser(user: Omit<User, "createdAt"> & { createdAt?: number }): Promise<User>;
  getUserById(id: string): Promise<User | null>;
  getUserByEmail(email: string): Promise<User | null>;
  updateUser(id: string, patch: Partial<Omit<User, "id">>): Promise<User>;

  // credentials (passkeys)
  createCredential(cred: Credential): Promise<Credential>;
  getCredentialById(id: string): Promise<Credential | null>;
  getCredentialsByUserId(userId: string): Promise<Credential[]>;
  updateCredentialCounter(id: string, counter: number, lastUsedAt: number): Promise<void>;
  updateCredentialName(id: string, deviceName: string | null): Promise<void>;
  deleteCredential(id: string): Promise<void>;

  // sessions
  createSession(session: Session): Promise<Session>;
  getSession(id: string): Promise<Session | null>;
  updateSession(id: string, patch: Partial<Omit<Session, "id">>): Promise<void>;
  deleteSession(id: string): Promise<void>;
  deleteUserSessions(userId: string): Promise<void>;

  // verifications (magic link / otp / webauthn challenges)
  createVerification(v: Verification): Promise<Verification>;
  getVerification(id: string): Promise<Verification | null>;
  incrementVerificationAttempts(id: string): Promise<number>;
  deleteVerification(id: string): Promise<void>;

  // totp
  setTotp(secret: TotpSecret): Promise<void>;
  getTotp(userId: string): Promise<TotpSecret | null>;
  deleteTotp(userId: string): Promise<void>;

  // account recovery codes (SHA-256 hashes; single-use)
  setRecoveryCodes(userId: string, codeHashes: string[]): Promise<void>;
  getRecoveryCodes(userId: string): Promise<string[] | null>;

  // rate limiting — atomic-ish counter with a TTL window
  rateLimitHit(key: string, windowMs: number): Promise<{ count: number; resetAt: number }>;

  /** Purge expired sessions, verifications, and rate-limit rows. Call on a
   *  schedule (Workers Cron, a gateway timer, etc.). */
  deleteExpired(now: number): Promise<void>;

  // ---- audit log (OPTIONAL) ----
  // Append-only security-event log. These are optional so existing custom
  // adapters keep working; core only records/serves events when they're present.

  /** Append one audit event. Best-effort — must never throw into the auth flow. */
  recordAuthEvent?(event: AuthEvent): Promise<void>;
  /** Most-recent-first events for a user. `before` paginates by createdAt (ms). */
  listAuthEvents?(userId: string, opts?: { limit?: number; before?: number }): Promise<AuthEvent[]>;
  /** Prune audit events older than `before` (unix ms), for retention policies. */
  deleteAuthEventsBefore?(before: number): Promise<void>;

  // ---- OAuth identity links (OPTIONAL) ----
  // Maps an external provider identity to a local user so linking survives an
  // email change. Optional so adapters without OAuth support still compile; the
  // OAuth plugin no-ops the link when they're absent (see @fullstacktechnyc/passwordless-oauth).

  /** Attach a provider identity to a user (idempotent on provider+id). */
  linkOAuthAccount?(account: OAuthAccount): Promise<void>;
  /** Resolve a provider identity to its link, or null. */
  getOAuthAccount?(provider: string, providerAccountId: string): Promise<OAuthAccount | null>;
  /** All provider identities linked to a user. */
  getOAuthAccountsByUser?(userId: string): Promise<OAuthAccount[]>;
  /** Remove a provider identity link. */
  unlinkOAuthAccount?(provider: string, providerAccountId: string): Promise<void>;
}

/** A link between an external OAuth provider identity and a local user. */
export interface OAuthAccount {
  /** Provider slug, e.g. "google" | "github". */
  provider: string;
  /** The provider's stable account id (Google `sub`, GitHub numeric id). */
  providerAccountId: string;
  userId: string;
  createdAt: number;
}

// ---- Email adapter ---------------------------------------------------------

export interface EmailMessage {
  to: string;
  subject: string;
  html: string;
  text: string;
  /** Sender identity, e.g. "Example <auth@example.com>" or "auth@example.com".
   *  Set by core from config.magicLink.from; adapters may fall back to their
   *  own default when absent. */
  from?: string;
}

/** Every email backend (Cloudflare Email, Resend, SMTP, Mailgun) implements this. */
export interface EmailAdapter {
  send(message: EmailMessage): Promise<void>;
}

// ---- Configuration ---------------------------------------------------------

export interface CookieOptions {
  name?: string;
  /** Override the auto-derived cookie domain (e.g. ".example.com" for SSO). */
  domain?: string;
  sameSite?: "Lax" | "Strict" | "None";
  secure?: boolean;
  path?: string;
}

export interface AuthConfig {
  storage: StorageAdapter;
  email: EmailAdapter;

  /** Signing secret for cookies/tokens. 32+ random bytes, from an env secret. */
  secret: string;

  /** WebAuthn Relying Party ID — the registrable domain, e.g. "example.com".
   *  Must be the site's domain or a parent of it (no scheme, no port). */
  rpID: string;
  /** Human-readable RP name shown in the passkey prompt. */
  rpName: string;
  /** Allowed origin(s) for WebAuthn + magic-link links, e.g.
   *  "https://example.com". First entry is used to build links. */
  origin: string | string[];

  /** Base path the router owns. Default "/api/auth". */
  basePath?: string;

  cookie?: CookieOptions;

  session?: {
    /** Session lifetime in ms. Default 7 days. */
    ttlMs?: number;
  };

  magicLink?: {
    /** Magic-link token lifetime in ms. Default 15 min. */
    ttlMs?: number;
    /** From address for auth emails. */
    from: string;
  };

  otp?: {
    /** Email OTP (the link's 2FA step) lifetime in ms. Default 10 min. */
    ttlMs?: number;
    /** Number of digits. Default 6. */
    digits?: number;
    /** Max verification attempts before the OTP is burned. Default 5. */
    maxAttempts?: number;
  };

  /** Require a second factor after magic-link login. When "otp", an email code
   *  is sent as the 2FA step (your original spec). When "totp", an authenticator
   *  code is required if enrolled. "off" disables 2FA. Default "otp". */
  secondFactor?: "otp" | "totp" | "off";

  rateLimit?: {
    /** Max auth attempts per identifier per window. Default 5. */
    max?: number;
    /** Max attempts per client IP per sensitive endpoint per window, to blunt
     *  brute force from one source. Higher than `max` to tolerate shared NAT.
     *  Default 30. */
    ipMax?: number;
    /** Window in ms. Default 15 min. */
    windowMs?: number;
  };

  passkey?: {
    /** WebAuthn user-verification requirement. Default "required" — a passkey
     *  only counts as a strong single factor when the user actually verifies
     *  (biometric/PIN). Relax to "preferred" only if you must support
     *  authenticators that can't verify. */
    userVerification?: "required" | "preferred" | "discouraged";
  };

  recovery?: {
    /** How many single-use recovery codes to mint. Default 10. */
    count?: number;
  };

  audit?: {
    /** Record security events (logins, passkey/2FA changes, logout-all) to the
     *  storage adapter's audit log. Default `true` when the adapter supports it;
     *  a no-op otherwise. Set `false` to disable even on a capable adapter. */
    enabled?: boolean;
    /** Fired on every recorded event — forward to a SIEM, webhook, etc. Runs
     *  best-effort; a throw here never breaks the auth flow. */
    onEvent?: (event: AuthEvent) => void | Promise<void>;
    /** Email the user when a login arrives from an unrecognized device (a
     *  user-agent not seen in a prior login). Default `false`. */
    newDeviceAlerts?: boolean;
  };

  /** Optional allowlist — if set, only these emails/"@domain" entries may
   *  authenticate (mirrors Archeon's private-UAT gate). Empty/undefined = open. */
  allowedEmails?: string[];

  /** Set a JS-readable `pl_last_method` cookie on each successful login recording
   *  which method was used (`passkey` / `email` / `google` / `github`). The React
   *  login card uses it to lead returning users with the right method instead of
   *  funneling brand-new visitors into the passkey modal. It's a non-sensitive UI
   *  hint (not HttpOnly, survives logout), and reveals only that *some* account
   *  signed in on this browser. Default `true`; set `false` to omit it. */
  rememberLoginMethod?: boolean;

  /** When an allow-list-blocked account presents an otherwise-valid credential
   *  (e.g. a real passkey), reveal that it was *permitted*-denied rather than a
   *  generic failure. `true` gives friendlier "ask an admin" UX at the cost of a
   *  small account-enumeration signal; `false` (default) keeps denials
   *  indistinguishable from any other failed sign-in. See SECURITY.md. */
  revealAllowlistDenial?: boolean;

  /** Called after a brand-new user is created (first successful auth). */
  onSignUp?: (user: User) => void | Promise<void>;

  /** Optional plugins that contribute extra routes under the auth base path
   *  (e.g. the OAuth plugin's `/oauth/*`). Core stays provider-agnostic; a plugin
   *  finishes a login through `PluginContext.completeLogin`. */
  plugins?: AuthPlugin[];
}

// ---- Plugin API ------------------------------------------------------------
// A tiny seam so external packages (e.g. @fullstacktechnyc/passwordless-oauth)
// can add routes and complete logins WITHOUT core knowing anything about them.

/** A single route a plugin registers, relative to the auth base path. `path`
 *  may contain `:param` segments (e.g. `/oauth/:provider/callback`). */
export interface PluginRoute {
  method: "GET" | "POST" | "PUT" | "DELETE" | "PATCH";
  path: string;
  handler: (ctx: PluginRouteContext) => Promise<Response>;
}

export interface AuthPlugin {
  /** Stable identifier, used only for diagnostics. */
  name: string;
  routes: PluginRoute[];
}

export interface PluginRouteContext {
  request: Request;
  url: URL;
  /** Captured `:param` values from the route path. */
  params: Record<string, string>;
  /** Shared helpers + login completion. */
  plugin: PluginContext;
}

/** The primitives a plugin needs. Everything account-touching goes through
 *  `completeLogin` so the allow-list, session, cookies, and audit log stay in
 *  core's hands. */
export interface PluginContext {
  storage: StorageAdapter;
  /** Auth base path, e.g. "/api/auth". */
  basePath: string;
  /** Primary app origin, e.g. "https://example.com" — for building callback URLs. */
  origin: string;
  /** Relying-party display name. */
  rpName: string;
  /** App signing secret — derive your own keys from it (don't reuse verbatim). */
  secret: string;
  /** Whether an email passes the configured allow-list. */
  isEmailAllowed(email: string): boolean;
  /** Finish a login for an already-authenticated email: enforce the allow-list,
   *  upsert the (verified) user, optionally link an OAuth identity, open a
   *  session, set cookies, emit audit events, and return a redirect Response. */
  completeLogin(input: CompleteLoginInput): Promise<Response>;
}

export interface CompleteLoginInput {
  /** The provider-verified email. */
  email: string;
  request: Request;
  /** Audit `login` method label, e.g. "oauth:google". */
  method: string;
  /** Value for the `pl_last_method` UI-hint cookie, if applicable. */
  lastMethod?: "passkey" | "email" | "google" | "github";
  /** Link this provider identity to the account (first link emits `oauth_linked`). */
  oauth?: { provider: string; providerAccountId: string };
  /** Where to send the browser on success. Default `${origin}/?auth=ok`. */
  redirectTo?: string;
  /** Extra response headers to include (e.g. to clear a state cookie). */
  headers?: Headers;
}

// ---- Result / error types --------------------------------------------------

export class AuthError extends Error {
  constructor(
    public code: AuthErrorCode,
    message: string,
    public status: number = 400,
  ) {
    super(message);
    this.name = "AuthError";
  }
}

export type AuthErrorCode =
  | "rate_limited"
  | "invalid_token"
  | "expired"
  | "not_allowed"
  | "not_found"
  | "mfa_required"
  | "bad_request"
  | "misconfigured";