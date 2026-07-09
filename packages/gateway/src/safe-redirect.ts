// SPDX-License-Identifier: AGPL-3.0-or-later
// Guards the post-login `rd` (return destination) against open-redirect abuse.
// An attacker can craft auth.example.com/?rd=https://evil.com and mail it to a
// victim; without this check the login page would bounce them off-site after a
// successful sign-in. We only honor same-site destinations.

export function isSafeReturnUrl(rd: string | null | undefined, domainSuffix: string): boolean {
  if (!rd) return false;
  // Relative paths are same-origin (but not protocol-relative "//host").
  if (rd.startsWith("/") && !rd.startsWith("//")) return true;
  let u: URL;
  try {
    u = new URL(rd);
  } catch {
    return false;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") return false;
  const suffix = domainSuffix.replace(/^\./, "").toLowerCase();
  if (!suffix) return false;
  const host = u.hostname.toLowerCase();
  return host === suffix || host.endsWith("." + suffix);
}
