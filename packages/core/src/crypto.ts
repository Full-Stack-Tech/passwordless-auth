// SPDX-License-Identifier: AGPL-3.0-or-later
// WebCrypto-only primitives. No Node crypto, no dependency — runs identically on
// Workers, Deno, Bun, and Node 18+. Ported and generalized from the HMAC-session
// design proven in Archeon's worker/auth.ts.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ---- base64url -------------------------------------------------------------

export function base64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Returns an ArrayBuffer-backed view (Uint8Array<ArrayBuffer>) so it satisfies
// libraries whose types demand the concrete ArrayBuffer generic (@simplewebauthn).
export function base64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const bytes = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

export function encodeUtf8(s: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(encoder.encode(s));
}

export function decodeUtf8(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

// ---- random ----------------------------------------------------------------

/** Cryptographically-strong random token, base64url, `bytes` of entropy. */
export function randomToken(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64urlEncode(buf);
}

/** Numeric code of `digits` length, one digit at a time with per-byte rejection
 *  sampling (unbiased). Works for any length — unlike a single-integer approach,
 *  which overflows/deadlocks once 10^digits exceeds 2^32. */
export function randomNumericCode(digits = 6): string {
  const buf = new Uint8Array(1);
  let out = "";
  while (out.length < digits) {
    crypto.getRandomValues(buf);
    // Reject the biased tail (250..255) so each digit 0-9 is equally likely.
    if (buf[0]! < 250) out += (buf[0]! % 10).toString();
  }
  return out;
}

// ---- hashing / hmac --------------------------------------------------------

export async function sha256(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return base64urlEncode(new Uint8Array(digest));
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export async function hmacSign(secret: string, data: string): Promise<string> {
  const key = await hmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
  return base64urlEncode(new Uint8Array(sig));
}

export async function hmacVerify(secret: string, data: string, signature: string): Promise<boolean> {
  const expected = await hmacSign(secret, data);
  return timingSafeEqual(signature, expected);
}

// ---- symmetric encryption (AES-GCM) ----------------------------------------
// For secrets that must be recoverable (e.g. TOTP seeds), not just verified.
// The key is derived from the app signing secret; ciphertext is prefixed "enc:"
// so legacy plaintext values can be detected and migrated transparently.

const ENC_PREFIX = "enc:";

export async function deriveAesKey(secret: string): Promise<CryptoKey> {
  const material = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
  return crypto.subtle.importKey("raw", material, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptString(key: CryptoKey, plaintext: string): Promise<string> {
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(plaintext)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return ENC_PREFIX + base64urlEncode(out);
}

/** Decrypt an "enc:"-prefixed blob. Values without the prefix are returned as-is
 *  (legacy plaintext), so upgrading to encryption doesn't break existing rows. */
export async function decryptString(key: CryptoKey, value: string): Promise<string> {
  if (!value.startsWith(ENC_PREFIX)) return value;
  const data = base64urlDecode(value.slice(ENC_PREFIX.length));
  const iv = data.slice(0, 12);
  const ct = data.slice(12);
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return decodeUtf8(new Uint8Array(pt));
}

// ---- constant-time compare -------------------------------------------------

/** Constant-time string comparison. Inputs are base64url/hex of a fixed
 *  expected length, so early length exit does not leak secret material. */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}