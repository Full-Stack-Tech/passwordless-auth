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

/** Numeric OTP of `digits` length, uniformly distributed (rejection sampling). */
export function randomNumericCode(digits = 6): string {
  const max = 10 ** digits;
  // Reject values in the biased tail so every code is equally likely.
  const limit = Math.floor(0xffffffff / max) * max;
  const buf = new Uint32Array(1);
  let n: number;
  do {
    crypto.getRandomValues(buf);
    n = buf[0]!;
  } while (n >= limit);
  return (n % max).toString().padStart(digits, "0");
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

// ---- constant-time compare -------------------------------------------------

/** Constant-time string comparison. Inputs are base64url/hex of a fixed
 *  expected length, so early length exit does not leak secret material. */
export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}