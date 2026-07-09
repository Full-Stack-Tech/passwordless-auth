// SPDX-License-Identifier: AGPL-3.0-or-later
import { randomToken } from "./crypto.js";
import { newDeviceEmail } from "./emails.js";
import type { AuthEvent, AuthEventType, EmailAdapter, StorageAdapter, User } from "./types.js";

// Append-only auth-event logging. Every path here is BEST-EFFORT: a storage or
// hook failure must never turn a successful login into an error, so all writes
// are wrapped and swallowed. Recording is a no-op unless the configured storage
// adapter implements `recordAuthEvent` (the methods are optional so existing
// custom adapters keep working).

export interface AuditSettings {
  enabled: boolean;
  onEvent?: (event: AuthEvent) => void | Promise<void>;
  newDeviceAlerts: boolean;
}

export interface AuditContext {
  storage: StorageAdapter;
  audit: AuditSettings;
  email: EmailAdapter;
  rpName: string;
  from: string;
}

export interface RequestContext {
  ip?: string | null;
  userAgent?: string | null;
}

/** Record a single audit event. Never throws. */
export async function recordEvent(
  ctx: AuditContext,
  input: {
    userId: string | null;
    type: AuthEventType;
    detail?: Record<string, unknown> | null;
    ip?: string | null;
    userAgent?: string | null;
  },
): Promise<void> {
  if (!ctx.audit.enabled || !ctx.storage.recordAuthEvent) return;
  const event: AuthEvent = {
    id: randomToken(16),
    userId: input.userId,
    type: input.type,
    detail: input.detail ?? null,
    ip: input.ip ?? null,
    userAgent: input.userAgent ?? null,
    createdAt: Date.now(),
  };
  try {
    await ctx.storage.recordAuthEvent(event);
  } catch {
    /* audit is best-effort — a storage hiccup must not fail auth */
  }
  if (ctx.audit.onEvent) {
    try {
      await ctx.audit.onEvent(event);
    } catch {
      /* ditto for the consumer hook */
    }
  }
}

/** Record a successful login, flag an unrecognized device, and optionally email
 *  the user about it. `method` is the completing factor ("passkey", "totp", …). */
export async function noteLogin(
  ctx: AuditContext,
  user: User,
  req: RequestContext,
  method: string,
): Promise<void> {
  if (!ctx.audit.enabled || !ctx.storage.recordAuthEvent) return;

  // Decide new-device-ness BEFORE recording this login so "prior" excludes it.
  let isNewDevice = false;
  if (ctx.storage.listAuthEvents && req.userAgent) {
    try {
      const prior = await ctx.storage.listAuthEvents(user.id, { limit: 100 });
      const seenAnyLogin = prior.some((e) => e.type === "login");
      const seenThisDevice = prior.some((e) => e.type === "login" && e.userAgent === req.userAgent);
      // Only a "new device" once there's an established baseline — the very first
      // login has nothing to compare against and shouldn't alarm anyone.
      isNewDevice = seenAnyLogin && !seenThisDevice;
    } catch {
      /* ignore — fall back to not-a-new-device */
    }
  }

  await recordEvent(ctx, { userId: user.id, type: "login", detail: { method }, ip: req.ip, userAgent: req.userAgent });

  if (isNewDevice) {
    await recordEvent(ctx, { userId: user.id, type: "new_device", ip: req.ip, userAgent: req.userAgent });
    if (ctx.audit.newDeviceAlerts) {
      try {
        const tpl = newDeviceEmail(ctx.rpName, { ip: req.ip, userAgent: req.userAgent, when: new Date().toISOString() });
        await ctx.email.send({ to: user.email, from: ctx.from, ...tpl });
      } catch {
        /* best-effort */
      }
    }
  }
}
