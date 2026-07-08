// SPDX-License-Identifier: AGPL-3.0-or-later
import { randomNumericCode, randomToken, sha256, timingSafeEqual } from "./crypto.js";
import { AuthError } from "./types.js";
import type { StorageAdapter, Verification, VerificationType } from "./types.js";

// Create + consume short-lived verification secrets (magic-link tokens, email
// OTPs, and stored WebAuthn ceremony challenges). Only the SHA-256 hash of the
// secret is ever persisted; consumption is single-use and attempt-limited.

export interface IssuedSecret {
  /** The verification row id — travels in the link/cookie so we can look it up. */
  id: string;
  /** The raw secret to send to the user (link token or OTP). Never stored. */
  secret: string;
}

export async function issueVerification(
  storage: StorageAdapter,
  opts: {
    identifier: string;
    type: VerificationType;
    ttlMs: number;
    /** "token" -> long random string (magic link); "otp" -> numeric code. */
    kind: "token" | "otp";
    digits?: number;
    data?: string;
    now?: number;
  },
): Promise<IssuedSecret> {
  const now = opts.now ?? Date.now();
  const secret = opts.kind === "otp" ? randomNumericCode(opts.digits ?? 6) : randomToken(32);
  const id = randomToken(16);
  await storage.createVerification({
    id,
    identifier: opts.identifier.toLowerCase(),
    type: opts.type,
    hash: await sha256(secret),
    expiresAt: now + opts.ttlMs,
    attempts: 0,
    createdAt: now,
    data: opts.data ?? null,
  });
  return { id, secret };
}

export interface ConsumeResult {
  identifier: string;
  data?: string | null;
}

/** Verifies a secret against a stored verification, enforcing expiry and an
 *  attempt cap, and burns it on success. Throws AuthError otherwise. */
export async function consumeVerification(
  storage: StorageAdapter,
  opts: {
    id: string;
    secret: string;
    type: VerificationType;
    maxAttempts?: number;
    now?: number;
  },
): Promise<ConsumeResult> {
  const now = opts.now ?? Date.now();
  const v = await storage.getVerification(opts.id);
  if (!v || v.type !== opts.type) {
    throw new AuthError("invalid_token", "This code or link is invalid.", 400);
  }
  if (v.expiresAt < now) {
    await storage.deleteVerification(v.id);
    throw new AuthError("expired", "This code or link has expired.", 400);
  }
  const attempts = await storage.incrementVerificationAttempts(v.id);
  if (attempts > (opts.maxAttempts ?? 5)) {
    await storage.deleteVerification(v.id);
    throw new AuthError("rate_limited", "Too many attempts. Request a new code.", 429);
  }
  const provided = await sha256(opts.secret);
  if (!timingSafeEqual(provided, v.hash)) {
    throw new AuthError("invalid_token", "This code or link is invalid.", 400);
  }
  // Single-use: burn on success.
  await storage.deleteVerification(v.id);
  return { identifier: v.identifier, data: v.data ?? null };
}

/** Read a stored verification without consuming it (used to recover a pending
 *  WebAuthn challenge inside a ceremony). */
export async function peekVerification(
  storage: StorageAdapter,
  id: string,
  type: VerificationType,
  now = Date.now(),
): Promise<Verification | null> {
  const v = await storage.getVerification(id);
  if (!v || v.type !== type || v.expiresAt < now) return null;
  return v;
}