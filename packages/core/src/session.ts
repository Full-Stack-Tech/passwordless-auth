// SPDX-License-Identifier: AGPL-3.0-or-later
import { randomToken, sha256 } from "./crypto.js";
import type { Session, StorageAdapter } from "./types.js";

// Opaque, server-side, revocable sessions.
//
// The cookie holds a high-entropy random token; the STORE holds only its SHA-256
// hash. A stolen database row can't be replayed as a session, and any session can
// be revoked instantly (logout / "sign out everywhere") — the tradeoff vs a
// stateless JWT, chosen deliberately because passkeys already require a store.

const DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface CreateSessionInput {
  userId: string;
  mfaSatisfied: boolean;
  ip?: string | null;
  userAgent?: string | null;
  ttlMs?: number;
  now?: number;
}

/** Creates a session row and returns the raw token to set in the cookie. */
export async function createSession(
  storage: StorageAdapter,
  input: CreateSessionInput,
): Promise<{ token: string; session: Session }> {
  const now = input.now ?? Date.now();
  const token = randomToken(32);
  const id = await sha256(token);
  const session = await storage.createSession({
    id,
    userId: input.userId,
    mfaSatisfied: input.mfaSatisfied,
    ip: input.ip ?? null,
    userAgent: input.userAgent ?? null,
    createdAt: now,
    expiresAt: now + (input.ttlMs ?? DEFAULT_TTL_MS),
  });
  return { token, session };
}

/** Resolves a cookie token to a live session, or null. Expired sessions are
 *  deleted opportunistically. */
export async function resolveSession(
  storage: StorageAdapter,
  token: string | undefined | null,
  now = Date.now(),
): Promise<Session | null> {
  if (!token) return null;
  const id = await sha256(token);
  const session = await storage.getSession(id);
  if (!session) return null;
  if (session.expiresAt < now) {
    await storage.deleteSession(id);
    return null;
  }
  return session;
}

export async function markMfaSatisfied(storage: StorageAdapter, sessionId: string): Promise<void> {
  await storage.updateSession(sessionId, { mfaSatisfied: true });
}

export async function destroySession(storage: StorageAdapter, token: string): Promise<void> {
  await storage.deleteSession(await sha256(token));
}