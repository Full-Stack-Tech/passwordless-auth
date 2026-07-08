// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CookieOptions } from "./types.js";

// Minimal, dependency-free cookie parsing + serialization for the Fetch API.

export function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

export interface SerializeOptions extends CookieOptions {
  maxAge?: number; // seconds; 0 clears the cookie
  httpOnly?: boolean;
}

export function serializeCookie(name: string, value: string, opts: SerializeOptions = {}): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${opts.path ?? "/"}`);
  if (opts.httpOnly !== false) parts.push("HttpOnly");
  parts.push(`SameSite=${opts.sameSite ?? "Lax"}`);
  if (opts.secure !== false) parts.push("Secure");
  if (opts.domain) parts.push(`Domain=${opts.domain}`);
  if (opts.maxAge !== undefined) parts.push(`Max-Age=${opts.maxAge}`);
  return parts.join("; ");
}