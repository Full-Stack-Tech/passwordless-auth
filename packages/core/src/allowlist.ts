// SPDX-License-Identifier: AGPL-3.0-or-later
// Optional email allowlist — mirrors Archeon's private-UAT gate. An email is
// allowed if it exactly matches a listed address OR its domain matches a listed
// "@domain.com" entry. Case-insensitive. Undefined/empty allowlist = open signup.

export function isEmailAllowed(email: string, allowed: string[] | undefined): boolean {
  if (!allowed || allowed.length === 0) return true;
  const e = email.trim().toLowerCase();
  if (!e.includes("@")) return false;
  const domain = "@" + e.split("@")[1];
  return allowed
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean)
    .some((entry) => (entry.startsWith("@") ? entry === domain : entry === e));
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function isValidEmail(email: unknown): email is string {
  return typeof email === "string" && email.length <= 254 && EMAIL_RE.test(email.trim());
}