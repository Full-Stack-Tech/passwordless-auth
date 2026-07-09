// SPDX-License-Identifier: AGPL-3.0-or-later
import * as OTPAuth from "otpauth";
import { decryptString, deriveAesKey, encryptString, randomNumericCode, sha256, timingSafeEqual } from "./crypto.js";
import type { StorageAdapter, TotpSecret } from "./types.js";

// Authenticator-app 2FA (TOTP, RFC 6238) via `otpauth` — zero-dependency and
// edge-safe. This is the OPTIONAL stronger second factor; the default magic-link
// 2FA is email OTP (see verification.ts). Wrapped so consumers never import
// otpauth directly, keeping it swappable.

function totp(secret: string, issuer: string, label: string): OTPAuth.TOTP {
  return new OTPAuth.TOTP({
    issuer,
    label,
    algorithm: "SHA1", // authenticator-app default
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secret),
  });
}

export interface TotpEnrollment {
  secret: string; // base32
  /** otpauth:// URI to render as a QR code. */
  uri: string;
  /** Plaintext recovery codes — shown ONCE at enrollment, then only hashes kept. */
  recoveryCodes: string[];
}

/** Generates a new (unverified) TOTP secret + recovery codes and persists them.
 *  The user must confirm one code via `verifyTotpEnrollment` to activate it. */
export async function beginTotpEnrollment(
  storage: StorageAdapter,
  userId: string,
  issuer: string,
  accountLabel: string,
  appSecret: string,
  now = Date.now(),
): Promise<TotpEnrollment> {
  const secret = new OTPAuth.Secret({ size: 20 }).base32;
  const recoveryPlain = Array.from({ length: 10 }, () => randomNumericCode(10));
  const recoveryCodes = await Promise.all(recoveryPlain.map((c) => sha256(c)));
  const key = await deriveAesKey(appSecret);
  const record: TotpSecret = {
    userId,
    secret: await encryptString(key, secret), // encrypted at rest
    verified: false,
    recoveryCodes,
    createdAt: now,
  };
  await storage.setTotp(record);
  return {
    secret, // plaintext, shown once for the authenticator app / QR
    uri: totp(secret, issuer, accountLabel).toString(),
    recoveryCodes: recoveryPlain,
  };
}

/** Confirms enrollment by validating a code, flipping the secret to verified. */
export async function verifyTotpEnrollment(
  storage: StorageAdapter,
  userId: string,
  code: string,
  issuer: string,
  accountLabel: string,
  appSecret: string,
): Promise<boolean> {
  const rec = await storage.getTotp(userId);
  if (!rec) return false;
  const secret = await decryptString(await deriveAesKey(appSecret), rec.secret);
  const delta = totp(secret, issuer, accountLabel).validate({ token: code, window: 1 });
  if (delta === null) return false;
  await storage.setTotp({ ...rec, verified: true });
  await storage.updateUser(userId, { totpEnabled: true });
  return true;
}

/** Validates a TOTP code (or burns a recovery code) for an enrolled user. */
export async function verifyTotpLogin(
  storage: StorageAdapter,
  userId: string,
  code: string,
  issuer: string,
  accountLabel: string,
  appSecret: string,
): Promise<boolean> {
  const rec = await storage.getTotp(userId);
  if (!rec || !rec.verified) return false;

  const secret = await decryptString(await deriveAesKey(appSecret), rec.secret);
  const delta = totp(secret, issuer, accountLabel).validate({ token: code, window: 1 });
  if (delta !== null) return true;

  // Fall back to single-use recovery codes.
  const codeHash = await sha256(code.replace(/\s+/g, ""));
  const idx = rec.recoveryCodes.findIndex((h) => timingSafeEqual(h, codeHash));
  if (idx >= 0) {
    const remaining = rec.recoveryCodes.slice();
    remaining.splice(idx, 1);
    await storage.setTotp({ ...rec, recoveryCodes: remaining });
    return true;
  }
  return false;
}