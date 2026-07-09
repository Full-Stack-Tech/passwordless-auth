// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

// Framework-agnostic browser client for the @fullstacktechnyc/passwordless-core routes.
// The React hook/component are thin wrappers over this — you can use it directly
// in Astro islands, vanilla JS, Vue, etc.

export interface PublicUser {
  id: string;
  email: string;
  displayName: string | null;
  totpEnabled: boolean;
  /** True once the account has at least one passkey (phishing-resistant). Only
   *  present on the /session response; use it to nudge magic-link-only users. */
  hasPasskey?: boolean;
}

export interface PasskeyInfo {
  id: string;
  deviceName: string | null;
  createdAt: number;
  lastUsedAt: number | null;
}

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
  | "recovery_redeemed";

/** One entry from the account's security audit log. */
export interface AuthEvent {
  id: string;
  userId: string | null;
  type: AuthEventType;
  detail?: Record<string, unknown> | null;
  ip?: string | null;
  userAgent?: string | null;
  createdAt: number;
}

/** Returned by `enrollTotp()` — everything the user needs to add an authenticator
 *  app. Shown ONCE; the server only keeps the (encrypted) secret + code hashes. */
export interface TotpEnrollment {
  /** Base32 secret, for manual entry when a QR can't be scanned. */
  secret: string;
  /** `otpauth://` URI to render as a QR code. */
  uri: string;
  /** Single-use recovery codes — display once and tell the user to save them. */
  recoveryCodes: string[];
}

export type SessionState =
  | { authenticated: true; user: PublicUser }
  | { authenticated: false; mfaPending?: boolean; method?: "otp" | "totp" | "off" };

export interface PasswordlessClient {
  getSession(): Promise<SessionState>;
  sendMagicLink(email: string): Promise<{ ok: boolean }>;
  verifyOtp(code: string): Promise<{ ok: boolean }>;
  /** Re-send the email OTP for the current pending sign-in. Rate-limited server-side. */
  resendOtp(): Promise<{ ok: boolean }>;
  verifyTotp(code: string): Promise<{ ok: boolean }>;
  /** Full passkey login (usernameless/discoverable). Resolves to the user. */
  loginWithPasskey(): Promise<PublicUser>;
  /** Register a passkey on the currently-authenticated account. */
  registerPasskey(deviceName?: string): Promise<{ credentialId: string }>;
  /** List the authenticated user's passkeys. */
  listPasskeys(): Promise<PasskeyInfo[]>;
  renamePasskey(credentialId: string, name: string | null): Promise<void>;
  deletePasskey(credentialId: string): Promise<void>;
  logout(): Promise<void>;
  /** Revoke every session for the user (sign out everywhere). */
  logoutAll(): Promise<void>;
  /** Begin authenticator-app (TOTP) enrollment. Requires an authenticated
   *  session. Returns the secret/URI/recovery codes to show once. */
  enrollTotp(): Promise<TotpEnrollment>;
  /** Confirm TOTP enrollment with a code from the authenticator app. Throws if
   *  the code doesn't match; resolves once 2FA is active on the account. */
  confirmTotpEnrollment(code: string): Promise<{ ok: boolean }>;
  /** Generate fresh single-use account recovery codes (shown once). */
  generateRecoveryCodes(): Promise<string[]>;
  redeemRecoveryCode(email: string, code: string): Promise<{ remaining: number }>;
  /** Recent security events for the signed-in user (most recent first). Empty if
   *  the server's storage adapter doesn't keep an audit log. */
  getAuthEvents(opts?: { limit?: number; before?: number }): Promise<AuthEvent[]>;
  /** True if this browser can do WebAuthn at all. */
  isPasskeySupported(): boolean;
}

export function createClient(opts: { basePath?: string } = {}): PasswordlessClient {
  const base = (opts.basePath ?? "/api/auth").replace(/\/$/, "");

  async function call<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(base + path, {
      credentials: "include",
      headers: { "content-type": "application/json" },
      ...init,
    });
    const data = (await res.json().catch(() => ({}))) as T & { error?: string; message?: string };
    if (!res.ok) throw new ClientError(data.message ?? "Request failed", data.error, res.status);
    return data;
  }

  return {
    getSession() {
      return call<SessionState>("/session");
    },
    sendMagicLink(email) {
      return call("/magic-link/start", { method: "POST", body: JSON.stringify({ email }) });
    },
    verifyOtp(code) {
      return call("/otp/verify", { method: "POST", body: JSON.stringify({ code }) });
    },
    resendOtp() {
      return call<{ ok: boolean }>("/otp/resend", { method: "POST", body: "{}" });
    },
    verifyTotp(code) {
      return call("/totp/verify", { method: "POST", body: JSON.stringify({ code }) });
    },
    async loginWithPasskey() {
      const { options, challengeId } = await call<{
        options: PublicKeyCredentialRequestOptionsJSON;
        challengeId: string;
      }>("/passkey/authenticate/start", { method: "POST", body: "{}" });
      const response = await startAuthentication({ optionsJSON: options });
      const result = await call<{ ok: boolean; user: PublicUser }>("/passkey/authenticate/finish", {
        method: "POST",
        body: JSON.stringify({ challengeId, response }),
      });
      return result.user;
    },
    async registerPasskey(deviceName) {
      const { options, challengeId } = await call<{
        options: PublicKeyCredentialCreationOptionsJSON;
        challengeId: string;
      }>("/passkey/register/start", { method: "POST", body: "{}" });
      const response = await startRegistration({ optionsJSON: options });
      return call<{ credentialId: string }>("/passkey/register/finish", {
        method: "POST",
        body: JSON.stringify({ challengeId, response, deviceName }),
      });
    },
    async listPasskeys() {
      return (await call<{ passkeys: PasskeyInfo[] }>("/passkey/list")).passkeys;
    },
    async renamePasskey(credentialId, name) {
      await call("/passkey/rename", { method: "POST", body: JSON.stringify({ credentialId, name }) });
    },
    async deletePasskey(credentialId) {
      await call("/passkey/delete", { method: "POST", body: JSON.stringify({ credentialId }) });
    },
    logout() {
      return call<void>("/logout", { method: "POST" });
    },
    async logoutAll() {
      await call("/logout-all", { method: "POST" });
    },
    enrollTotp() {
      return call<TotpEnrollment>("/totp/enroll/start", { method: "POST", body: "{}" });
    },
    confirmTotpEnrollment(code) {
      return call<{ ok: boolean }>("/totp/enroll/verify", { method: "POST", body: JSON.stringify({ code }) });
    },
    async generateRecoveryCodes() {
      return (await call<{ codes: string[] }>("/recovery/generate", { method: "POST", body: "{}" })).codes;
    },
    async redeemRecoveryCode(email, code) {
      return call<{ remaining: number }>("/recovery/redeem", { method: "POST", body: JSON.stringify({ email, code }) });
    },
    async getAuthEvents(opts) {
      const q = new URLSearchParams();
      if (opts?.limit != null) q.set("limit", String(opts.limit));
      if (opts?.before != null) q.set("before", String(opts.before));
      const qs = q.toString();
      return (await call<{ events: AuthEvent[] }>(`/audit${qs ? `?${qs}` : ""}`)).events;
    },
    isPasskeySupported() {
      return typeof window !== "undefined" && !!window.PublicKeyCredential;
    },
  };
}

export class ClientError extends Error {
  constructor(
    message: string,
    public code: string | undefined,
    public status: number,
  ) {
    super(message);
    this.name = "ClientError";
  }
}