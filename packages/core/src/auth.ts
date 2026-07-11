// SPDX-License-Identifier: AGPL-3.0-or-later
import { isEmailAllowed, isValidEmail } from "./allowlist.js";
import { parseCookies, serializeCookie } from "./cookies.js";
import { randomToken } from "./crypto.js";
import { magicLinkEmail, otpEmail } from "./emails.js";
import {
  finishPasskeyAuthentication,
  finishPasskeyRegistration,
  startPasskeyAuthentication,
  startPasskeyRegistration,
} from "./passkey.js";
import {
  createSession,
  destroySession,
  markMfaSatisfied,
  resolveSession,
} from "./session.js";
import {
  beginTotpEnrollment,
  verifyTotpEnrollment,
  verifyTotpLogin,
} from "./totp.js";
import {
  generateRecoveryCodes,
  recoveryCodesRemaining,
  redeemRecoveryCode,
} from "./recovery.js";
import { AuthError } from "./types.js";
import type { AuthConfig, AuthPlugin, CompleteLoginInput, PluginContext, PluginRoute, Session, User } from "./types.js";
import { consumeVerification, issueVerification } from "./verification.js";
import { noteLogin, recordEvent, type AuditContext, type AuditSettings, type RequestContext } from "./audit.js";

// createAuth() returns the whole auth surface behind ONE stable object. Host apps
// mount `auth.handler` on their `${basePath}/*` routes and call `auth.getSession`
// in their own code. Nothing about the underlying engine leaks out.

const OTP_COOKIE = "pl_otp";
const LAST_METHOD_COOKIE = "pl_last_method";

interface ResolvedConfig extends Required<Omit<AuthConfig, "cookie" | "session" | "magicLink" | "otp" | "rateLimit" | "passkey" | "recovery" | "allowedEmails" | "audit" | "plugins" | "onSignUp">> {
  basePath: string;
  cookieName: string;
  cookieDomain?: string;
  cookieSameSite: "Lax" | "Strict" | "None";
  cookieSecure: boolean;
  sessionTtlMs: number;
  magicLinkTtlMs: number;
  magicLinkFrom: string;
  otpTtlMs: number;
  otpDigits: number;
  otpMaxAttempts: number;
  rateMax: number;
  rateIpMax: number;
  rateWindowMs: number;
  /** WebAuthn UV requirement, satisfies passkey.ts RpParams. */
  userVerification: "required" | "preferred" | "discouraged";
  recoveryCount: number;
  allowedEmails?: string[];
  audit: AuditSettings;
  plugins: AuthPlugin[];
  onSignUp?: (user: User) => void | Promise<void>;
}

export interface Auth {
  /** Fetch handler for `${basePath}/*`. Returns null for non-auth routes so the
   *  host app can continue handling the request. */
  handler(request: Request): Promise<Response | null>;
  /** Resolve the current authenticated + MFA-satisfied session, or null. */
  getSession(request: Request): Promise<{ session: Session; user: User } | null>;
  config: ResolvedConfig;
}

export function createAuth(config: AuthConfig): Auth {
  const cfg = resolveConfig(config);
  const { storage } = cfg;

  async function getSession(request: Request): Promise<{ session: Session; user: User } | null> {
    const token = parseCookies(request.headers.get("cookie"))[cfg.cookieName];
    const session = await resolveSession(storage, token);
    if (!session || !session.mfaSatisfied) return null;
    const user = await storage.getUserById(session.userId);
    if (!user) return null;
    return { session, user };
  }

  async function handler(request: Request): Promise<Response | null> {
    const url = new URL(request.url);
    if (!url.pathname.startsWith(cfg.basePath + "/") && url.pathname !== cfg.basePath) {
      return null;
    }
    const route = url.pathname.slice(cfg.basePath.length) || "/";
    try {
      return await dispatch(route, request, url, cfg);
    } catch (err) {
      if (err instanceof AuthError) {
        return json({ error: err.code, message: err.message }, err.status);
      }
      throw err;
    }
  }

  return { handler, getSession, config: cfg };
}

// ---- routing ---------------------------------------------------------------

async function dispatch(route: string, request: Request, url: URL, cfg: ResolvedConfig): Promise<Response> {
  const m = request.method.toUpperCase();
  const key = `${m} ${route}`;
  switch (key) {
    case "GET /session":
      return handleSession(request, cfg);
    case "GET /audit":
      return handleAuditList(request, url, cfg);
    case "POST /logout":
      return handleLogout(request, cfg);
    case "POST /logout-all":
      return handleLogoutAll(request, cfg);

    case "POST /recovery/generate":
      return handleRecoveryGenerate(request, cfg);
    case "GET /recovery/status":
      return handleRecoveryStatus(request, cfg);
    case "POST /recovery/redeem":
      return handleRecoveryRedeem(request, cfg);

    case "POST /magic-link/start":
      return handleMagicLinkStart(request, cfg);
    case "GET /magic-link/verify":
      return handleMagicLinkVerify(request, url, cfg);

    case "POST /otp/verify":
      return handleOtpVerify(request, cfg);
    case "POST /otp/resend":
      return handleOtpResend(request, cfg);
    case "POST /totp/verify":
      return handleTotpVerify(request, cfg);

    case "POST /passkey/authenticate/start":
      return handlePasskeyAuthStart(request, cfg);
    case "POST /passkey/authenticate/finish":
      return handlePasskeyAuthFinish(request, cfg);
    case "POST /passkey/register/start":
      return handlePasskeyRegStart(request, cfg);
    case "POST /passkey/register/finish":
      return handlePasskeyRegFinish(request, cfg);
    case "GET /passkey/list":
      return handlePasskeyList(request, cfg);
    case "POST /passkey/rename":
      return handlePasskeyRename(request, cfg);
    case "POST /passkey/delete":
      return handlePasskeyDelete(request, cfg);

    case "POST /totp/enroll/start":
      return handleTotpEnrollStart(request, cfg);
    case "POST /totp/enroll/verify":
      return handleTotpEnrollVerify(request, cfg);

    default: {
      // Built-in routes miss → give registered plugins a chance (e.g. OAuth's
      // /oauth/*). Plugin routes never shadow core routes since they run last.
      const matched = matchPluginRoute(cfg.plugins, request.method.toUpperCase(), route);
      if (matched) {
        return matched.route.handler({ request, url, params: matched.params, plugin: pluginContext(cfg) });
      }
      return json({ error: "not_found", message: "Unknown auth route." }, 404);
    }
  }
}

// ---- magic link ------------------------------------------------------------

async function handleMagicLinkStart(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const body = await readJson(request);
  const email = String(body.email ?? "").trim().toLowerCase();
  if (!isValidEmail(email)) throw new AuthError("bad_request", "Enter a valid email address.", 400);

  await guardIp(cfg, request, "ml");
  await enforceRateLimit(cfg, `ml:${email}`);

  // Note: we return ok regardless of allowlist/existence to avoid leaking which
  // emails are registered. The gate is enforced at verify time.
  if (isEmailAllowed(email, cfg.allowedEmails)) {
    const { id, secret } = await issueVerification(cfg.storage, {
      identifier: email,
      type: "magic_link",
      kind: "token",
      ttlMs: cfg.magicLinkTtlMs,
    });
    const link = new URL(cfg.basePath + "/magic-link/verify", primaryOrigin(cfg));
    link.searchParams.set("id", id);
    link.searchParams.set("token", secret);
    const tpl = magicLinkEmail(cfg.rpName, link.toString());
    await cfg.email.send({ to: email, from: cfg.magicLinkFrom, ...tpl });
  }

  return json({ ok: true });
}

async function handleMagicLinkVerify(request: Request, url: URL, cfg: ResolvedConfig): Promise<Response> {
  const id = url.searchParams.get("id") ?? "";
  const token = url.searchParams.get("token") ?? "";
  const appOrigin = primaryOrigin(cfg);

  let identifier: string;
  try {
    ({ identifier } = await consumeVerification(cfg.storage, { id, secret: token, type: "magic_link" }));
  } catch {
    return redirect(`${appOrigin}/?auth=error`);
  }

  if (!isEmailAllowed(identifier, cfg.allowedEmails)) {
    return redirect(`${appOrigin}/?auth=denied`);
  }

  const user = await upsertUser(cfg, identifier);

  // Decide whether a second factor is still owed.
  const needsSecond =
    cfg.secondFactor === "otp" || (cfg.secondFactor === "totp" && user.totpEnabled);

  const { token: sessionToken } = await createSession(cfg.storage, {
    userId: user.id,
    mfaSatisfied: !needsSecond,
    ip: clientIp(request),
    userAgent: request.headers.get("user-agent"),
    ttlMs: cfg.sessionTtlMs,
  });

  const headers = new Headers();
  appendSessionCookie(headers, cfg, sessionToken);

  if (cfg.secondFactor === "otp") {
    // Email OTP is the 2FA step: mint a code, email it, stash its id in a cookie.
    headers.append("Set-Cookie", await issueEmailOtp(cfg, user.email));
    headers.set("Location", `${appOrigin}/?auth=otp`);
    return new Response(null, { status: 302, headers });
  }

  if (!needsSecond) {
    await noteLogin(auditCtx(cfg), user, reqCtx(request), "magic_link");
    appendLastMethodCookie(headers, cfg, "email");
  }
  headers.set("Location", needsSecond ? `${appOrigin}/?auth=totp` : `${appOrigin}/?auth=ok`);
  return new Response(null, { status: 302, headers });
}

// ---- second factor: email OTP ----------------------------------------------

// Mints an email OTP for the user, emails it, and returns the Set-Cookie value
// that stashes the pending verification id. Shared by magic-link verify and the
// /otp/resend endpoint so both mint codes identically.
async function issueEmailOtp(cfg: ResolvedConfig, email: string): Promise<string> {
  const { id: otpId, secret: code } = await issueVerification(cfg.storage, {
    identifier: email,
    type: "email_otp",
    kind: "otp",
    digits: cfg.otpDigits,
    ttlMs: cfg.otpTtlMs,
  });
  await cfg.email.send({ to: email, from: cfg.magicLinkFrom, ...otpEmail(cfg.rpName, code) });
  return serializeCookie(OTP_COOKIE, otpId, cookieOpts(cfg, Math.ceil(cfg.otpTtlMs / 1000)));
}

// Re-send the email OTP for a pending (mfa-unsatisfied) session. Rate-limited by
// IP and per-account to prevent using it as an email-flooding primitive.
async function handleOtpResend(request: Request, cfg: ResolvedConfig): Promise<Response> {
  await guardIp(cfg, request, "otp");
  if (cfg.secondFactor !== "otp") throw new AuthError("bad_request", "Email OTP isn't the configured second factor.", 400);

  const session = await resolveSession(cfg.storage, parseCookies(request.headers.get("cookie"))[cfg.cookieName]);
  if (!session) throw new AuthError("bad_request", "No pending sign-in.", 400);
  if (session.mfaSatisfied) return json({ ok: true });

  const user = await cfg.storage.getUserById(session.userId);
  if (!user) throw new AuthError("bad_request", "No pending sign-in.", 400);

  await enforceRateLimit(cfg, `otp-resend:${user.email}`);
  const headers = new Headers();
  headers.append("Set-Cookie", await issueEmailOtp(cfg, user.email));
  return json({ ok: true }, 200, headers);
}

async function handleOtpVerify(request: Request, cfg: ResolvedConfig): Promise<Response> {
  await guardIp(cfg, request, "otp");
  const body = await readJson(request);
  const code = String(body.code ?? "").replace(/\s+/g, "");
  const cookies = parseCookies(request.headers.get("cookie"));
  const sessionToken = cookies[cfg.cookieName];
  const otpId = cookies[OTP_COOKIE];

  const session = await resolveSession(cfg.storage, sessionToken);
  if (!session) throw new AuthError("bad_request", "No pending sign-in.", 400);
  if (session.mfaSatisfied) return json({ ok: true });
  if (!otpId) throw new AuthError("bad_request", "No pending code. Start over.", 400);

  try {
    await consumeVerification(cfg.storage, {
      id: otpId,
      secret: code,
      type: "email_otp",
      maxAttempts: cfg.otpMaxAttempts,
    });
  } catch (e) {
    await recordEvent(auditCtx(cfg), { userId: session.userId, type: "login_failed", detail: { method: "email_otp" }, ...reqCtx(request) });
    throw e;
  }

  await markMfaSatisfied(cfg.storage, session.id);
  const user = await cfg.storage.getUserById(session.userId);
  if (user) await noteLogin(auditCtx(cfg), user, reqCtx(request), "email_otp");
  const headers = new Headers();
  headers.append("Set-Cookie", serializeCookie(OTP_COOKIE, "", cookieOpts(cfg, 0)));
  appendLastMethodCookie(headers, cfg, "email");
  return json({ ok: true }, 200, headers);
}

// ---- second factor: TOTP ---------------------------------------------------

async function handleTotpVerify(request: Request, cfg: ResolvedConfig): Promise<Response> {
  await guardIp(cfg, request, "totp");
  const body = await readJson(request);
  const code = String(body.code ?? "");
  const session = await resolveSession(cfg.storage, parseCookies(request.headers.get("cookie"))[cfg.cookieName]);
  if (!session) throw new AuthError("bad_request", "No pending sign-in.", 400);
  if (session.mfaSatisfied) return json({ ok: true });

  const user = await cfg.storage.getUserById(session.userId);
  // A missing user behind a valid pending session is an internal inconsistency,
  // not a distinct outcome — surface it as an ordinary code mismatch so the
  // response can't be used to probe account state.
  if (!user) throw new AuthError("invalid_token", "That code didn't match.", 400);
  const ok = await verifyTotpLogin(cfg.storage, user.id, code, cfg.rpName, user.email, cfg.secret);
  if (!ok) {
    await recordEvent(auditCtx(cfg), { userId: user.id, type: "login_failed", detail: { method: "totp" }, ...reqCtx(request) });
    throw new AuthError("invalid_token", "That code didn't match.", 400);
  }

  await markMfaSatisfied(cfg.storage, session.id);
  await noteLogin(auditCtx(cfg), user, reqCtx(request), "totp");
  const headers = new Headers();
  appendLastMethodCookie(headers, cfg, "email");
  return json({ ok: true }, 200, headers);
}

// ---- passkey authentication ------------------------------------------------

async function handlePasskeyAuthStart(request: Request, cfg: ResolvedConfig): Promise<Response> {
  await guardIp(cfg, request, "pk");
  const { options, challengeId } = await startPasskeyAuthentication(cfg.storage, cfg);
  return json({ options, challengeId });
}

async function handlePasskeyAuthFinish(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const body = await readJson(request);
  const { user } = await finishPasskeyAuthentication(cfg.storage, cfg, {
    challengeId: String(body.challengeId ?? ""),
    response: body.response,
  });
  if (!isEmailAllowed(user.email, cfg.allowedEmails)) {
    // The passkey was valid but the account isn't allow-listed. By default we
    // stay indistinguishable from a failed authentication so an attacker can't
    // learn that a given credential/account is real-but-blocked. Opt in to the
    // friendlier "ask an admin" signal with `revealAllowlistDenial: true`.
    if (cfg.revealAllowlistDenial) {
      throw new AuthError("not_allowed", "This account isn't permitted here.", 403);
    }
    throw new AuthError("invalid_token", "Passkey authentication failed.", 400);
  }
  // A passkey with user verification is a strong single factor — no extra 2FA.
  const { token } = await createSession(cfg.storage, {
    userId: user.id,
    mfaSatisfied: true,
    ip: clientIp(request),
    userAgent: request.headers.get("user-agent"),
    ttlMs: cfg.sessionTtlMs,
  });
  const headers = new Headers();
  appendSessionCookie(headers, cfg, token);
  appendLastMethodCookie(headers, cfg, "passkey");
  await noteLogin(auditCtx(cfg), user, reqCtx(request), "passkey");
  return json({ ok: true, user: publicUser(user) }, 200, headers);
}

// ---- passkey registration (requires an authenticated session) --------------

async function handlePasskeyRegStart(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const { options, challengeId } = await startPasskeyRegistration(cfg.storage, cfg, auth.user);
  return json({ options, challengeId });
}

async function handlePasskeyRegFinish(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const body = await readJson(request);
  const credential = await finishPasskeyRegistration(cfg.storage, cfg, {
    userId: auth.user.id,
    challengeId: String(body.challengeId ?? ""),
    response: body.response,
    deviceName: body.deviceName ? String(body.deviceName) : undefined,
  });
  await recordEvent(auditCtx(cfg), { userId: auth.user.id, type: "passkey_added", detail: { credentialId: credential.id, deviceName: credential.deviceName ?? null }, ...reqCtx(request) });
  return json({ ok: true, credentialId: credential.id });
}

// ---- passkey management (requires an authenticated session) -----------------

async function handlePasskeyList(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const creds = await cfg.storage.getCredentialsByUserId(auth.user.id);
  return json({
    passkeys: creds.map((c) => ({
      id: c.id,
      deviceName: c.deviceName ?? null,
      createdAt: c.createdAt,
      lastUsedAt: c.lastUsedAt ?? null,
    })),
  });
}

async function handlePasskeyRename(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const body = await readJson(request);
  const cred = await ownedCredential(cfg, auth.user.id, String(body.credentialId ?? ""));
  await cfg.storage.updateCredentialName(cred.id, body.name ? String(body.name).slice(0, 100) : null);
  await recordEvent(auditCtx(cfg), { userId: auth.user.id, type: "passkey_renamed", detail: { credentialId: cred.id }, ...reqCtx(request) });
  return json({ ok: true });
}

async function handlePasskeyDelete(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const body = await readJson(request);
  const cred = await ownedCredential(cfg, auth.user.id, String(body.credentialId ?? ""));
  await cfg.storage.deleteCredential(cred.id);
  await recordEvent(auditCtx(cfg), { userId: auth.user.id, type: "passkey_removed", detail: { credentialId: cred.id }, ...reqCtx(request) });
  return json({ ok: true });
}

// Resolve a credential id and assert it belongs to the caller (no cross-user
// deletes/renames).
async function ownedCredential(cfg: ResolvedConfig, userId: string, credentialId: string) {
  const cred = credentialId ? await cfg.storage.getCredentialById(credentialId) : null;
  if (!cred || cred.userId !== userId) throw new AuthError("not_found", "Passkey not found.", 404);
  return cred;
}

// ---- TOTP enrollment (requires an authenticated session) -------------------

async function handleTotpEnrollStart(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const enrollment = await beginTotpEnrollment(cfg.storage, auth.user.id, cfg.rpName, auth.user.email, cfg.secret);
  return json(enrollment);
}

async function handleTotpEnrollVerify(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const body = await readJson(request);
  const ok = await verifyTotpEnrollment(cfg.storage, auth.user.id, String(body.code ?? ""), cfg.rpName, auth.user.email, cfg.secret);
  if (!ok) throw new AuthError("invalid_token", "That code didn't match.", 400);
  await recordEvent(auditCtx(cfg), { userId: auth.user.id, type: "totp_enabled", ...reqCtx(request) });
  return json({ ok: true });
}

// ---- session / logout ------------------------------------------------------

async function handleSession(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const token = parseCookies(request.headers.get("cookie"))[cfg.cookieName];
  const session = await resolveSession(cfg.storage, token);
  if (!session) return json({ authenticated: false });
  const user = await cfg.storage.getUserById(session.userId);
  if (!user) return json({ authenticated: false });
  if (!session.mfaSatisfied) {
    return json({ authenticated: false, mfaPending: true, method: cfg.secondFactor });
  }
  // hasPasskey lets the UI nudge users still on the (phishable) magic-link path
  // to enroll a phishing-resistant passkey.
  const creds = await cfg.storage.getCredentialsByUserId(user.id);
  return json({ authenticated: true, user: { ...publicUser(user), hasPasskey: creds.length > 0 } });
}

// Recent security events for the signed-in user (most recent first). Returns an
// empty list if the storage adapter doesn't implement the audit log.
async function handleAuditList(request: Request, url: URL, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  if (!cfg.storage.listAuthEvents) return json({ events: [] });
  const rawLimit = Number(url.searchParams.get("limit"));
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(1, rawLimit), 200) : 50;
  const rawBefore = Number(url.searchParams.get("before"));
  const before = Number.isFinite(rawBefore) && rawBefore > 0 ? rawBefore : undefined;
  const events = await cfg.storage.listAuthEvents(auth.user.id, { limit, before });
  return json({ events });
}

async function handleLogout(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const token = parseCookies(request.headers.get("cookie"))[cfg.cookieName];
  if (token) {
    const session = await resolveSession(cfg.storage, token);
    await destroySession(cfg.storage, token);
    if (session) await recordEvent(auditCtx(cfg), { userId: session.userId, type: "logout", ...reqCtx(request) });
  }
  const headers = new Headers();
  headers.append("Set-Cookie", serializeCookie(cfg.cookieName, "", cookieOpts(cfg, 0)));
  return json({ ok: true }, 200, headers);
}

// Revoke every session for the user (e.g. lost/stolen device). Requires a
// current authenticated session.
async function handleLogoutAll(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  await cfg.storage.deleteUserSessions(auth.user.id);
  await recordEvent(auditCtx(cfg), { userId: auth.user.id, type: "logout_all", ...reqCtx(request) });
  const headers = new Headers();
  headers.append("Set-Cookie", serializeCookie(cfg.cookieName, "", cookieOpts(cfg, 0)));
  return json({ ok: true }, 200, headers);
}

// ---- account recovery codes ------------------------------------------------

async function handleRecoveryGenerate(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  const codes = await generateRecoveryCodes(cfg.storage, auth.user.id, cfg.recoveryCount);
  await recordEvent(auditCtx(cfg), { userId: auth.user.id, type: "recovery_generated", detail: { count: codes.length }, ...reqCtx(request) });
  // Shown exactly once — only hashes are stored.
  return json({ codes });
}

async function handleRecoveryStatus(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const auth = await requireSession(request, cfg);
  return json({ remaining: await recoveryCodesRemaining(cfg.storage, auth.user.id) });
}

async function handleRecoveryRedeem(request: Request, cfg: ResolvedConfig): Promise<Response> {
  const body = await readJson(request);
  const email = String(body.email ?? "").trim().toLowerCase();
  const code = String(body.code ?? "");
  if (!isValidEmail(email) || !code) throw new AuthError("bad_request", "Email and recovery code are required.", 400);

  await guardIp(cfg, request, "rc");
  await enforceRateLimit(cfg, `rc:${email}`);

  // Generic failure to avoid revealing which emails exist or have codes.
  const fail = () => new AuthError("invalid_token", "That recovery code is invalid.", 400);
  if (!isEmailAllowed(email, cfg.allowedEmails)) throw fail();
  const user = await cfg.storage.getUserByEmail(email);
  if (!user) throw fail();
  const ok = await redeemRecoveryCode(cfg.storage, user.id, code);
  if (!ok) throw fail();

  // A recovery code is a strong, pre-issued secret — grant a full session so the
  // user can get back in and re-enroll a passkey. Old sessions stay valid; the
  // client should prompt to review devices / regenerate codes.
  const { token } = await createSession(cfg.storage, {
    userId: user.id,
    mfaSatisfied: true,
    ip: clientIp(request),
    userAgent: request.headers.get("user-agent"),
    ttlMs: cfg.sessionTtlMs,
  });
  const headers = new Headers();
  appendSessionCookie(headers, cfg, token);
  appendLastMethodCookie(headers, cfg, "email");
  const remaining = await recoveryCodesRemaining(cfg.storage, user.id);
  await recordEvent(auditCtx(cfg), { userId: user.id, type: "recovery_redeemed", detail: { remaining }, ...reqCtx(request) });
  await noteLogin(auditCtx(cfg), user, reqCtx(request), "recovery");
  return json({ ok: true, remaining }, 200, headers);
}

// ---- shared helpers --------------------------------------------------------

async function requireSession(request: Request, cfg: ResolvedConfig): Promise<{ session: Session; user: User }> {
  const token = parseCookies(request.headers.get("cookie"))[cfg.cookieName];
  const session = await resolveSession(cfg.storage, token);
  if (!session || !session.mfaSatisfied) throw new AuthError("not_allowed", "Sign in required.", 401);
  const user = await cfg.storage.getUserById(session.userId);
  // Session resolved but the user row is gone — treat as not-signed-in rather
  // than confirming an account existed.
  if (!user) throw new AuthError("not_allowed", "Sign in required.", 401);
  return { session, user };
}

async function upsertUser(cfg: ResolvedConfig, email: string): Promise<User> {
  const existing = await cfg.storage.getUserByEmail(email);
  if (existing) {
    if (!existing.emailVerified) return cfg.storage.updateUser(existing.id, { emailVerified: true });
    return existing;
  }
  const user = await cfg.storage.createUser({
    id: randomToken(16),
    email,
    emailVerified: true,
    totpEnabled: false,
  });
  await cfg.onSignUp?.(user);
  return user;
}

async function enforceRateLimit(cfg: ResolvedConfig, key: string): Promise<void> {
  const { count } = await cfg.storage.rateLimitHit(key, cfg.rateWindowMs);
  if (count > cfg.rateMax) {
    throw new AuthError("rate_limited", "Too many attempts. Try again later.", 429);
  }
}

// Throttle a sensitive endpoint per client IP, to blunt brute force from one
// source (complements the per-identifier limit and per-code attempt caps).
// No-ops when the IP is unknown.
async function guardIp(cfg: ResolvedConfig, request: Request, bucket: string): Promise<void> {
  const ip = clientIp(request);
  if (!ip) return;
  const { count } = await cfg.storage.rateLimitHit(`ip:${bucket}:${ip}`, cfg.rateWindowMs);
  if (count > cfg.rateIpMax) {
    throw new AuthError("rate_limited", "Too many attempts from this network. Try again later.", 429);
  }
}

function appendSessionCookie(headers: Headers, cfg: ResolvedConfig, token: string): void {
  headers.append("Set-Cookie", serializeCookie(cfg.cookieName, token, cookieOpts(cfg, Math.ceil(cfg.sessionTtlMs / 1000))));
}

// A JS-readable hint (not HttpOnly) recording which method the user last signed
// in with, so the login UI can lead returning users appropriately. Non-sensitive
// and long-lived; deliberately NOT cleared on logout (it's a device-level hint).
function appendLastMethodCookie(headers: Headers, cfg: ResolvedConfig, method: "passkey" | "email" | "google" | "github"): void {
  if (!cfg.rememberLoginMethod) return;
  headers.append(
    "Set-Cookie",
    serializeCookie(LAST_METHOD_COOKIE, method, { ...cookieOpts(cfg, 180 * 24 * 60 * 60), httpOnly: false }),
  );
}

function cookieOpts(cfg: ResolvedConfig, maxAge: number) {
  return {
    path: "/",
    httpOnly: true,
    sameSite: cfg.cookieSameSite,
    secure: cfg.cookieSecure,
    domain: cfg.cookieDomain,
    maxAge,
  };
}

function publicUser(u: User) {
  return { id: u.id, email: u.email, displayName: u.displayName ?? null, totpEnabled: u.totpEnabled };
}

function primaryOrigin(cfg: ResolvedConfig): string {
  return Array.isArray(cfg.origin) ? cfg.origin[0]! : cfg.origin;
}

function clientIp(request: Request): string | null {
  return (
    request.headers.get("cf-connecting-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    null
  );
}

// Bundle the pieces the audit helpers need out of the resolved config.
function auditCtx(cfg: ResolvedConfig): AuditContext {
  return { storage: cfg.storage, audit: cfg.audit, email: cfg.email, rpName: cfg.rpName, from: cfg.magicLinkFrom };
}
function reqCtx(request: Request): RequestContext {
  return { ip: clientIp(request), userAgent: request.headers.get("user-agent") };
}

// ---- plugin seam -----------------------------------------------------------

// Match a plugin route ("METHOD /a/:b/c") against the incoming path, capturing
// any `:param` segments.
function matchPluginRoute(
  plugins: AuthPlugin[],
  method: string,
  route: string,
): { route: PluginRoute; params: Record<string, string> } | null {
  for (const plugin of plugins) {
    for (const r of plugin.routes) {
      if (r.method.toUpperCase() !== method) continue;
      const params = matchPath(r.path, route);
      if (params) return { route: r, params };
    }
  }
  return null;
}

function matchPath(pattern: string, path: string): Record<string, string> | null {
  const pp = pattern.split("/").filter(Boolean);
  const ap = path.split("/").filter(Boolean);
  if (pp.length !== ap.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < pp.length; i++) {
    const seg = pp[i]!;
    const val = ap[i]!;
    if (seg.startsWith(":")) params[seg.slice(1)] = decodeURIComponent(val);
    else if (seg !== val) return null;
  }
  return params;
}

function pluginContext(cfg: ResolvedConfig): PluginContext {
  return {
    storage: cfg.storage,
    basePath: cfg.basePath,
    origin: primaryOrigin(cfg),
    rpName: cfg.rpName,
    secret: cfg.secret,
    isEmailAllowed: (email) => isEmailAllowed(email.trim().toLowerCase(), cfg.allowedEmails),
    completeLogin: (input) => completeLogin(cfg, input),
  };
}

// Finish a login a plugin has already authenticated. Every account-touching step
// (allow-list, user upsert, identity link, session, cookies, audit) lives here so
// a plugin can't bypass core's guarantees.
async function completeLogin(cfg: ResolvedConfig, input: CompleteLoginInput): Promise<Response> {
  const appOrigin = primaryOrigin(cfg);
  const email = input.email.trim().toLowerCase();
  if (!isValidEmail(email)) return redirect(`${appOrigin}/?auth=error`);
  if (!isEmailAllowed(email, cfg.allowedEmails)) return redirect(`${appOrigin}/?auth=denied`);

  const user = await upsertUser(cfg, email);

  // Link the provider identity; first link emits `oauth_linked`. No-ops when the
  // storage adapter doesn't implement the optional OAuth methods.
  if (input.oauth && cfg.storage.linkOAuthAccount && cfg.storage.getOAuthAccount) {
    const existing = await cfg.storage.getOAuthAccount(input.oauth.provider, input.oauth.providerAccountId);
    if (!existing) {
      await cfg.storage.linkOAuthAccount({ ...input.oauth, userId: user.id, createdAt: Date.now() });
      await recordEvent(auditCtx(cfg), {
        userId: user.id,
        type: "oauth_linked",
        detail: { provider: input.oauth.provider },
        ...reqCtx(input.request),
      });
    }
  }

  const { token } = await createSession(cfg.storage, {
    userId: user.id,
    mfaSatisfied: true, // the provider is the factor; no email OTP to the same inbox
    ip: clientIp(input.request),
    userAgent: input.request.headers.get("user-agent"),
    ttlMs: cfg.sessionTtlMs,
  });
  const headers = input.headers ?? new Headers();
  appendSessionCookie(headers, cfg, token);
  if (input.lastMethod) appendLastMethodCookie(headers, cfg, input.lastMethod);
  await noteLogin(auditCtx(cfg), user, reqCtx(input.request), input.method);

  headers.set("Location", input.redirectTo ?? `${appOrigin}/?auth=ok`);
  return new Response(null, { status: 302, headers });
}

async function readJson(request: Request): Promise<Record<string, unknown>> {
  try {
    const data = await request.json();
    return (data && typeof data === "object" ? data : {}) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function json(data: unknown, status = 200, headers = new Headers()): Response {
  headers.set("content-type", "application/json");
  return new Response(JSON.stringify(data), { status, headers });
}

function redirect(location: string): Response {
  return new Response(null, { status: 302, headers: { Location: location } });
}

// ---- config resolution -----------------------------------------------------

function resolveConfig(c: AuthConfig): ResolvedConfig {
  if (!c.secret || c.secret.length < 16) {
    throw new AuthError("misconfigured", "config.secret must be at least 16 characters.", 500);
  }
  const magicLinkFrom = c.magicLink?.from;
  if (!magicLinkFrom) {
    throw new AuthError("misconfigured", "config.magicLink.from is required.", 500);
  }
  return {
    storage: c.storage,
    email: c.email,
    secret: c.secret,
    rpID: c.rpID,
    rpName: c.rpName,
    origin: c.origin,
    secondFactor: c.secondFactor ?? "otp",
    basePath: (c.basePath ?? "/api/auth").replace(/\/$/, ""),
    cookieName: c.cookie?.name ?? "pl_session",
    cookieDomain: c.cookie?.domain,
    cookieSameSite: c.cookie?.sameSite ?? "Lax",
    cookieSecure: c.cookie?.secure ?? true,
    sessionTtlMs: c.session?.ttlMs ?? 7 * 24 * 60 * 60 * 1000,
    magicLinkTtlMs: c.magicLink?.ttlMs ?? 15 * 60 * 1000,
    magicLinkFrom,
    otpTtlMs: c.otp?.ttlMs ?? 10 * 60 * 1000,
    otpDigits: c.otp?.digits ?? 6,
    otpMaxAttempts: c.otp?.maxAttempts ?? 5,
    rateMax: c.rateLimit?.max ?? 5,
    rateIpMax: c.rateLimit?.ipMax ?? 30,
    rateWindowMs: c.rateLimit?.windowMs ?? 15 * 60 * 1000,
    userVerification: c.passkey?.userVerification ?? "required",
    recoveryCount: c.recovery?.count ?? 10,
    allowedEmails: c.allowedEmails,
    revealAllowlistDenial: c.revealAllowlistDenial ?? false,
    rememberLoginMethod: c.rememberLoginMethod ?? true,
    plugins: c.plugins ?? [],
    audit: {
      enabled: c.audit?.enabled ?? true,
      onEvent: c.audit?.onEvent,
      newDeviceAlerts: c.audit?.newDeviceAlerts ?? false,
    },
    onSignUp: c.onSignUp,
  };
}