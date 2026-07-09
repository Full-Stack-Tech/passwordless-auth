// SPDX-License-Identifier: AGPL-3.0-or-later
import { sha256, timingSafeEqual } from "./crypto.js";
import type { StorageAdapter } from "./types.js";

// Account recovery codes — the escape hatch for "lost my email AND my passkey".
// Codes are shown to the user exactly once at generation; only their SHA-256
// hashes are stored, and each code is single-use. This is the account-level
// recovery factor (distinct from TOTP recovery codes, which only bypass the
// TOTP step).

// Unambiguous alphabet (no 0/O/1/I/L) for codes people may read/transcribe.
const ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

function genCode(): string {
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  let s = "";
  for (const b of bytes) s += ALPHABET[b % ALPHABET.length];
  return `${s.slice(0, 5)}-${s.slice(5)}`;
}

/** Normalize for hashing/compare: strip separators, uppercase. */
function normalize(code: string): string {
  return code.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

/** Mint `count` fresh codes, store their hashes (replacing any existing set),
 *  and return the plaintext codes to show the user ONCE. */
export async function generateRecoveryCodes(
  storage: StorageAdapter,
  userId: string,
  count = 10,
): Promise<string[]> {
  const plain = Array.from({ length: count }, genCode);
  const hashes = await Promise.all(plain.map((c) => sha256(normalize(c))));
  await storage.setRecoveryCodes(userId, hashes);
  return plain;
}

/** Consume a recovery code. Returns true and burns it on success. */
export async function redeemRecoveryCode(
  storage: StorageAdapter,
  userId: string,
  code: string,
): Promise<boolean> {
  const codes = await storage.getRecoveryCodes(userId);
  if (!codes || codes.length === 0) return false;
  const provided = await sha256(normalize(code));
  const idx = codes.findIndex((h) => timingSafeEqual(h, provided));
  if (idx < 0) return false;
  const remaining = codes.slice();
  remaining.splice(idx, 1);
  await storage.setRecoveryCodes(userId, remaining);
  return true;
}

export async function recoveryCodesRemaining(storage: StorageAdapter, userId: string): Promise<number> {
  return (await storage.getRecoveryCodes(userId))?.length ?? 0;
}
