// SPDX-License-Identifier: AGPL-3.0-or-later
import type {
  AuthEvent,
  Credential,
  OAuthAccount,
  Session,
  StorageAdapter,
  TotpSecret,
  User,
  Verification,
} from "@fullstacktechnyc/passwordless-core";
import type { SqlDriver } from "./drivers.js";
import { SCHEMA_STATEMENTS } from "./schema.js";

// StorageAdapter over any SqlDriver. Row<->entity mapping lives here so the
// booleans/JSON encoding is in exactly one place.

export interface SqlStorage extends StorageAdapter {
  /** Create tables if absent. Call once at startup (or via a migration step). */
  migrate(): Promise<void>;
}

export function createSqlStorage(driver: SqlDriver): SqlStorage {
  const b = (v: boolean) => (v ? 1 : 0);

  // Postgres returns BIGINT columns as strings (to avoid precision loss) while
  // SQLite returns numbers; Number() normalizes both. Booleans are INTEGER 0/1.
  const n = (v: unknown) => Number(v);

  const toUser = (r: any): User => ({
    id: r.id,
    email: r.email,
    emailVerified: !!r.email_verified,
    displayName: r.display_name ?? null,
    totpEnabled: !!r.totp_enabled,
    createdAt: n(r.created_at),
  });
  const toCredential = (r: any): Credential => ({
    id: r.id,
    userId: r.user_id,
    publicKey: r.public_key,
    counter: n(r.counter),
    transports: r.transports ? JSON.parse(r.transports) : undefined,
    deviceName: r.device_name ?? null,
    createdAt: n(r.created_at),
    lastUsedAt: r.last_used_at == null ? null : n(r.last_used_at),
  });
  const toSession = (r: any): Session => ({
    id: r.id,
    userId: r.user_id,
    expiresAt: n(r.expires_at),
    createdAt: n(r.created_at),
    mfaSatisfied: !!r.mfa_satisfied,
    ip: r.ip ?? null,
    userAgent: r.user_agent ?? null,
  });
  const toVerification = (r: any): Verification => ({
    id: r.id,
    identifier: r.identifier,
    type: r.type,
    hash: r.hash,
    expiresAt: n(r.expires_at),
    attempts: n(r.attempts),
    createdAt: n(r.created_at),
    data: r.data ?? null,
  });
  const toTotp = (r: any): TotpSecret => ({
    userId: r.user_id,
    secret: r.secret,
    verified: !!r.verified,
    recoveryCodes: JSON.parse(r.recovery_codes),
    createdAt: n(r.created_at),
  });
  const toAuthEvent = (r: any): AuthEvent => ({
    id: r.id,
    userId: r.user_id ?? null,
    type: r.type,
    detail: r.detail ? JSON.parse(r.detail) : null,
    ip: r.ip ?? null,
    userAgent: r.user_agent ?? null,
    createdAt: n(r.created_at),
  });
  const toOAuthAccount = (r: any): OAuthAccount => ({
    provider: r.provider,
    providerAccountId: r.provider_account_id,
    userId: r.user_id,
    createdAt: n(r.created_at),
  });

  return {
    async migrate() {
      // Run one statement at a time: D1's exec() treats each newline as a
      // statement boundary and rejects multi-line CREATE TABLEs, whereas a
      // prepared single statement is fine on both D1 and SQLite.
      for (const stmt of SCHEMA_STATEMENTS) await driver.run(stmt);
    },

    // users
    async createUser(u) {
      const createdAt = u.createdAt ?? Date.now();
      await driver.run(
        `INSERT INTO pa_users (id, email, email_verified, display_name, totp_enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [u.id, u.email.toLowerCase(), b(u.emailVerified), u.displayName ?? null, b(u.totpEnabled), createdAt],
      );
      return { ...u, email: u.email.toLowerCase(), displayName: u.displayName ?? null, createdAt };
    },
    async getUserById(id) {
      const r = await driver.get(`SELECT * FROM pa_users WHERE id = ?`, [id]);
      return r ? toUser(r) : null;
    },
    async getUserByEmail(email) {
      const r = await driver.get(`SELECT * FROM pa_users WHERE email = ?`, [email.toLowerCase()]);
      return r ? toUser(r) : null;
    },
    async updateUser(id, patch) {
      const sets: string[] = [];
      const vals: unknown[] = [];
      if (patch.email !== undefined) (sets.push("email = ?"), vals.push(patch.email.toLowerCase()));
      if (patch.emailVerified !== undefined) (sets.push("email_verified = ?"), vals.push(b(patch.emailVerified)));
      if (patch.displayName !== undefined) (sets.push("display_name = ?"), vals.push(patch.displayName ?? null));
      if (patch.totpEnabled !== undefined) (sets.push("totp_enabled = ?"), vals.push(b(patch.totpEnabled)));
      if (sets.length) await driver.run(`UPDATE pa_users SET ${sets.join(", ")} WHERE id = ?`, [...vals, id]);
      const r = await driver.get(`SELECT * FROM pa_users WHERE id = ?`, [id]);
      if (!r) throw new Error("user not found after update");
      return toUser(r);
    },

    // credentials
    async createCredential(c) {
      await driver.run(
        `INSERT INTO pa_credentials (id, user_id, public_key, counter, transports, device_name, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [c.id, c.userId, c.publicKey, c.counter, c.transports ? JSON.stringify(c.transports) : null, c.deviceName ?? null, c.createdAt, c.lastUsedAt ?? null],
      );
      return c;
    },
    async getCredentialById(id) {
      const r = await driver.get(`SELECT * FROM pa_credentials WHERE id = ?`, [id]);
      return r ? toCredential(r) : null;
    },
    async getCredentialsByUserId(userId) {
      const rows = await driver.all(`SELECT * FROM pa_credentials WHERE user_id = ?`, [userId]);
      return rows.map(toCredential);
    },
    async updateCredentialCounter(id, counter, lastUsedAt) {
      await driver.run(`UPDATE pa_credentials SET counter = ?, last_used_at = ? WHERE id = ?`, [counter, lastUsedAt, id]);
    },
    async updateCredentialName(id, deviceName) {
      await driver.run(`UPDATE pa_credentials SET device_name = ? WHERE id = ?`, [deviceName, id]);
    },
    async deleteCredential(id) {
      await driver.run(`DELETE FROM pa_credentials WHERE id = ?`, [id]);
    },

    // sessions
    async createSession(s) {
      await driver.run(
        `INSERT INTO pa_sessions (id, user_id, expires_at, created_at, mfa_satisfied, ip, user_agent)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [s.id, s.userId, s.expiresAt, s.createdAt, b(s.mfaSatisfied), s.ip ?? null, s.userAgent ?? null],
      );
      return s;
    },
    async getSession(id) {
      const r = await driver.get(`SELECT * FROM pa_sessions WHERE id = ?`, [id]);
      return r ? toSession(r) : null;
    },
    async updateSession(id, patch) {
      const sets: string[] = [];
      const vals: unknown[] = [];
      if (patch.mfaSatisfied !== undefined) (sets.push("mfa_satisfied = ?"), vals.push(b(patch.mfaSatisfied)));
      if (patch.expiresAt !== undefined) (sets.push("expires_at = ?"), vals.push(patch.expiresAt));
      if (sets.length) await driver.run(`UPDATE pa_sessions SET ${sets.join(", ")} WHERE id = ?`, [...vals, id]);
    },
    async deleteSession(id) {
      await driver.run(`DELETE FROM pa_sessions WHERE id = ?`, [id]);
    },
    async deleteUserSessions(userId) {
      await driver.run(`DELETE FROM pa_sessions WHERE user_id = ?`, [userId]);
    },

    // verifications
    async createVerification(v) {
      await driver.run(
        `INSERT INTO pa_verifications (id, identifier, type, hash, expires_at, attempts, created_at, data)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [v.id, v.identifier, v.type, v.hash, v.expiresAt, v.attempts, v.createdAt, v.data ?? null],
      );
      return v;
    },
    async getVerification(id) {
      const r = await driver.get(`SELECT * FROM pa_verifications WHERE id = ?`, [id]);
      return r ? toVerification(r) : null;
    },
    async incrementVerificationAttempts(id) {
      await driver.run(`UPDATE pa_verifications SET attempts = attempts + 1 WHERE id = ?`, [id]);
      const r = await driver.get<{ attempts: number }>(`SELECT attempts FROM pa_verifications WHERE id = ?`, [id]);
      return r == null ? Infinity : Number(r.attempts);
    },
    async deleteVerification(id) {
      await driver.run(`DELETE FROM pa_verifications WHERE id = ?`, [id]);
    },

    // totp
    async setTotp(s) {
      await driver.run(
        `INSERT INTO pa_totp (user_id, secret, verified, recovery_codes, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, verified = excluded.verified, recovery_codes = excluded.recovery_codes`,
        [s.userId, s.secret, b(s.verified), JSON.stringify(s.recoveryCodes), s.createdAt],
      );
    },
    async getTotp(userId) {
      const r = await driver.get(`SELECT * FROM pa_totp WHERE user_id = ?`, [userId]);
      return r ? toTotp(r) : null;
    },
    async deleteTotp(userId) {
      await driver.run(`DELETE FROM pa_totp WHERE user_id = ?`, [userId]);
    },

    // recovery codes (hashes, JSON array)
    async setRecoveryCodes(userId, codeHashes) {
      await driver.run(
        `INSERT INTO pa_recovery (user_id, codes) VALUES (?, ?)
         ON CONFLICT(user_id) DO UPDATE SET codes = excluded.codes`,
        [userId, JSON.stringify(codeHashes)],
      );
    },
    async getRecoveryCodes(userId) {
      const r = await driver.get<{ codes: string }>(`SELECT codes FROM pa_recovery WHERE user_id = ?`, [userId]);
      return r ? (JSON.parse(r.codes) as string[]) : null;
    },

    // rate limiting — read-then-write (adequate for auth throttling)
    async rateLimitHit(key, windowMs) {
      const now = Date.now();
      const cur = await driver.get<{ count: number; reset_at: number }>(
        `SELECT count, reset_at FROM pa_rate_limits WHERE key = ?`,
        [key],
      );
      if (!cur || Number(cur.reset_at) < now) {
        const resetAt = now + windowMs;
        await driver.run(
          `INSERT INTO pa_rate_limits (key, count, reset_at) VALUES (?, 1, ?)
           ON CONFLICT(key) DO UPDATE SET count = 1, reset_at = excluded.reset_at`,
          [key, resetAt],
        );
        return { count: 1, resetAt };
      }
      await driver.run(`UPDATE pa_rate_limits SET count = count + 1 WHERE key = ?`, [key]);
      return { count: Number(cur.count) + 1, resetAt: Number(cur.reset_at) };
    },

    async deleteExpired(now) {
      await driver.run(`DELETE FROM pa_sessions WHERE expires_at < ?`, [now]);
      await driver.run(`DELETE FROM pa_verifications WHERE expires_at < ?`, [now]);
      await driver.run(`DELETE FROM pa_rate_limits WHERE reset_at < ?`, [now]);
    },

    // audit log (append-only)
    async recordAuthEvent(e: AuthEvent) {
      await driver.run(
        `INSERT INTO pa_auth_events (id, user_id, type, detail, ip, user_agent, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [e.id, e.userId ?? null, e.type, e.detail ? JSON.stringify(e.detail) : null, e.ip ?? null, e.userAgent ?? null, e.createdAt],
      );
    },
    async listAuthEvents(userId: string, opts?: { limit?: number; before?: number }) {
      const limit = Math.min(Math.max(1, opts?.limit ?? 50), 500);
      if (opts?.before) {
        const rows = await driver.all(
          `SELECT * FROM pa_auth_events WHERE user_id = ? AND created_at < ? ORDER BY created_at DESC LIMIT ?`,
          [userId, opts.before, limit],
        );
        return rows.map(toAuthEvent);
      }
      const rows = await driver.all(
        `SELECT * FROM pa_auth_events WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`,
        [userId, limit],
      );
      return rows.map(toAuthEvent);
    },
    async deleteAuthEventsBefore(before: number) {
      await driver.run(`DELETE FROM pa_auth_events WHERE created_at < ?`, [before]);
    },

    // oauth identity links
    async linkOAuthAccount(a: OAuthAccount) {
      await driver.run(
        `INSERT INTO pa_oauth_accounts (provider, provider_account_id, user_id, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(provider, provider_account_id) DO UPDATE SET user_id = excluded.user_id`,
        [a.provider, a.providerAccountId, a.userId, a.createdAt],
      );
    },
    async getOAuthAccount(provider: string, providerAccountId: string) {
      const r = await driver.get(
        `SELECT * FROM pa_oauth_accounts WHERE provider = ? AND provider_account_id = ?`,
        [provider, providerAccountId],
      );
      return r ? toOAuthAccount(r) : null;
    },
    async getOAuthAccountsByUser(userId: string) {
      const rows = await driver.all(`SELECT * FROM pa_oauth_accounts WHERE user_id = ?`, [userId]);
      return rows.map(toOAuthAccount);
    },
    async unlinkOAuthAccount(provider: string, providerAccountId: string) {
      await driver.run(
        `DELETE FROM pa_oauth_accounts WHERE provider = ? AND provider_account_id = ?`,
        [provider, providerAccountId],
      );
    },
  };
}