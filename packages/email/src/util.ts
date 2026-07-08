// SPDX-License-Identifier: AGPL-3.0-or-later
// Parse a "Name <email@host>" or bare "email@host" sender string.
export function parseFrom(from: string): { email: string; name?: string } {
  const m = /^\s*(.*?)\s*<([^>]+)>\s*$/.exec(from);
  if (m) return { name: m[1] || undefined, email: m[2]!.trim() };
  return { email: from.trim() };
}

export class EmailSendError extends Error {
  constructor(provider: string, status: number, detail: string) {
    super(`[${provider}] email send failed (${status}): ${detail}`);
    this.name = "EmailSendError";
  }
}