// SPDX-License-Identifier: AGPL-3.0-or-later
// In-memory storage + capturing email adapters, for tests, examples, and local
// prototyping. NOT for production (all state is lost on restart, single process).

import type {
  AuthEvent,
  Credential,
  EmailAdapter,
  EmailMessage,
  OAuthAccount,
  Session,
  StorageAdapter,
  TotpSecret,
  User,
  Verification,
} from "./types.js";

export class MemoryStorage implements StorageAdapter {
  users = new Map<string, User>();
  credentials = new Map<string, Credential>();
  sessions = new Map<string, Session>();
  verifications = new Map<string, Verification>();
  totps = new Map<string, TotpSecret>();
  private rate = new Map<string, { count: number; resetAt: number }>();

  async createUser(u: Omit<User, "createdAt"> & { createdAt?: number }): Promise<User> {
    const user: User = { ...u, createdAt: u.createdAt ?? Date.now() };
    this.users.set(user.id, user);
    return user;
  }
  async getUserById(id: string) {
    return this.users.get(id) ?? null;
  }
  async getUserByEmail(email: string) {
    const e = email.toLowerCase();
    for (const u of this.users.values()) if (u.email.toLowerCase() === e) return u;
    return null;
  }
  async updateUser(id: string, patch: Partial<Omit<User, "id">>) {
    const u = this.users.get(id);
    if (!u) throw new Error("no user");
    const next = { ...u, ...patch };
    this.users.set(id, next);
    return next;
  }

  async createCredential(c: Credential) {
    this.credentials.set(c.id, c);
    return c;
  }
  async getCredentialById(id: string) {
    return this.credentials.get(id) ?? null;
  }
  async getCredentialsByUserId(userId: string) {
    return [...this.credentials.values()].filter((c) => c.userId === userId);
  }
  async updateCredentialCounter(id: string, counter: number, lastUsedAt: number) {
    const c = this.credentials.get(id);
    if (c) this.credentials.set(id, { ...c, counter, lastUsedAt });
  }
  async updateCredentialName(id: string, deviceName: string | null) {
    const c = this.credentials.get(id);
    if (c) this.credentials.set(id, { ...c, deviceName });
  }
  async deleteCredential(id: string) {
    this.credentials.delete(id);
  }

  async createSession(s: Session) {
    this.sessions.set(s.id, s);
    return s;
  }
  async getSession(id: string) {
    return this.sessions.get(id) ?? null;
  }
  async updateSession(id: string, patch: Partial<Omit<Session, "id">>) {
    const s = this.sessions.get(id);
    if (s) this.sessions.set(id, { ...s, ...patch });
  }
  async deleteSession(id: string) {
    this.sessions.delete(id);
  }
  async deleteUserSessions(userId: string) {
    for (const [id, s] of this.sessions) if (s.userId === userId) this.sessions.delete(id);
  }

  async createVerification(v: Verification) {
    this.verifications.set(v.id, v);
    return v;
  }
  async getVerification(id: string) {
    return this.verifications.get(id) ?? null;
  }
  async incrementVerificationAttempts(id: string) {
    const v = this.verifications.get(id);
    if (!v) return Infinity;
    const next = { ...v, attempts: v.attempts + 1 };
    this.verifications.set(id, next);
    return next.attempts;
  }
  async deleteVerification(id: string) {
    this.verifications.delete(id);
  }

  async setTotp(secret: TotpSecret) {
    this.totps.set(secret.userId, secret);
  }
  async getTotp(userId: string) {
    return this.totps.get(userId) ?? null;
  }
  async deleteTotp(userId: string) {
    this.totps.delete(userId);
  }

  recovery = new Map<string, string[]>();
  async setRecoveryCodes(userId: string, codeHashes: string[]) {
    this.recovery.set(userId, codeHashes);
  }
  async getRecoveryCodes(userId: string) {
    return this.recovery.get(userId) ?? null;
  }

  async deleteExpired(now: number) {
    for (const [id, s] of this.sessions) if (s.expiresAt < now) this.sessions.delete(id);
    for (const [id, v] of this.verifications) if (v.expiresAt < now) this.verifications.delete(id);
    for (const [k, r] of this.rate) if (r.resetAt < now) this.rate.delete(k);
  }

  async rateLimitHit(key: string, windowMs: number) {
    const now = Date.now();
    const cur = this.rate.get(key);
    if (!cur || cur.resetAt < now) {
      const fresh = { count: 1, resetAt: now + windowMs };
      this.rate.set(key, fresh);
      return fresh;
    }
    cur.count++;
    return cur;
  }

  authEvents: AuthEvent[] = [];
  async recordAuthEvent(e: AuthEvent) {
    this.authEvents.push(e);
  }
  async listAuthEvents(userId: string, opts?: { limit?: number; before?: number }) {
    const limit = Math.min(Math.max(1, opts?.limit ?? 50), 500);
    return this.authEvents
      .filter((e) => e.userId === userId && (opts?.before == null || e.createdAt < opts.before))
      .sort((a, b) => b.createdAt - a.createdAt)
      .slice(0, limit);
  }
  async deleteAuthEventsBefore(before: number) {
    this.authEvents = this.authEvents.filter((e) => e.createdAt >= before);
  }

  oauthAccounts: OAuthAccount[] = [];
  async linkOAuthAccount(a: OAuthAccount) {
    this.oauthAccounts = this.oauthAccounts.filter((x) => !(x.provider === a.provider && x.providerAccountId === a.providerAccountId));
    this.oauthAccounts.push(a);
  }
  async getOAuthAccount(provider: string, providerAccountId: string) {
    return this.oauthAccounts.find((x) => x.provider === provider && x.providerAccountId === providerAccountId) ?? null;
  }
  async getOAuthAccountsByUser(userId: string) {
    return this.oauthAccounts.filter((x) => x.userId === userId);
  }
  async unlinkOAuthAccount(provider: string, providerAccountId: string) {
    this.oauthAccounts = this.oauthAccounts.filter((x) => !(x.provider === provider && x.providerAccountId === providerAccountId));
  }
}

/** Email adapter that captures messages in memory instead of sending. */
export class CaptureEmail implements EmailAdapter {
  sent: EmailMessage[] = [];
  async send(message: EmailMessage) {
    this.sent.push(message);
  }
  get last(): EmailMessage | undefined {
    return this.sent.at(-1);
  }
}

/** Email adapter that logs to the console — handy for local `bun dev`. */
export class ConsoleEmail implements EmailAdapter {
  async send(message: EmailMessage) {
    // eslint-disable-next-line no-console
    console.log(`\n📧 To: ${message.to}\n   ${message.subject}\n   ${message.text.trim().replace(/\n/g, "\n   ")}\n`);
  }
}