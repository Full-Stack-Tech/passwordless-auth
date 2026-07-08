# passwordless-auth

**Sovereign, passwordless authentication you own.** Passkeys + magic links with
email 2FA, and nothing you don't control. Drop it into any React, Astro,
Next/OpenNext app — or run it as a forward-auth gateway in front of your
self-hosted services. Runs on Node, Bun, Deno, and Cloudflare Workers.

> Auth you *own* — no hosted provider, no per-MAU pricing, and **no platform
> owner in your dependency tree.**

## Why it exists

Every internal tool and SaaS needs the same thing: let real people in, securely,
without passwords. The usual answers are a hosted service you rent (Auth0, Clerk),
or a library a competitor just acquired. This is neither — it's a small, auditable
core you drop in and keep.

## Sovereign by design

The entire auth surface hides behind one stable API (`createAuth()`), so the
engine underneath is swappable. The dependency budget is deliberately tiny:

| Concern | What we use | Governance |
| --- | --- | --- |
| Passkeys / WebAuthn | [`@simplewebauthn/server`](https://simplewebauthn.dev) | community, MIT — the one thing you should never hand-roll |
| TOTP (optional 2FA) | [`otpauth`](https://github.com/hectorm/otpauth) | zero-dependency, edge-first |
| Sessions, magic links, OTP, HMAC | **WebCrypto** | no dependency at all |

No password hashing, no OAuth-app dance required, no owner who can change the terms.

## Features

- 🔑 **Passkeys** (discoverable/usernameless WebAuthn) — the primary factor
- ✉️ **Magic links** with a **one-time email code (2FA)** on link access
- 📱 Optional **TOTP** authenticator 2FA + recovery codes
- 🍪 Opaque, **revocable** server-side sessions (not stateless JWTs)
- 🛡️ Rate limiting, single-use attempt-capped codes, constant-time compares,
  no account enumeration, email allowlist gate
- 🔌 Pluggable **storage** (D1 · SQLite · Postgres · KV) and **email**
  (Cloudflare Email · Resend · SMTP · Mailgun)
- 🌐 Optional **forward-auth gateway** for Caddy / nginx / Traefik — protect any
  self-hosted service with zero per-service code

## Packages

| Package | Status | Purpose |
| --- | --- | --- |
| `@passwordless-auth/core` | ✅ built | Runtime-agnostic engine + Fetch handler |
| `@passwordless-auth/storage-sql` | ✅ built | D1 · `node:sqlite` · `bun:sqlite` · **Postgres** drivers |
| `@passwordless-auth/email` | ✅ built | Cloudflare Email · Resend · Mailgun |
| `@passwordless-auth/email-smtp` | ✅ built | SMTP (nodemailer), Node-only |
| `@passwordless-auth/react` | ✅ built | `<AuthGate>` · `<PasswordlessLogin>` · `useAuth()` · headless `./client` |
| `@passwordless-auth/gateway` | ✅ built | Caddy/nginx/Traefik forward-auth server |
| `@passwordless-auth/cli` | ✅ built | `passwordless-auth init` · `secret` · `schema` |

Examples: [`examples/worker-d1`](examples/worker-d1) (Cloudflare Worker on D1) ·
[`examples/homelab-gateway`](examples/homelab-gateway) (Caddy forward-auth SSO).

Every flow is verified on real runtimes: magic-link → email-OTP → session and
passkey register + usernameless login (Workers+D1 via curl; passkeys via a
Playwright virtual authenticator); the gateway's `/verify` + JWT; and the full
flow against **real PostgreSQL 17**. **12 tests, all green.**

## Scaffold a project

```bash
npx @passwordless-auth/cli init --target worker --storage d1 --email cloudflare
npx @passwordless-auth/cli secret     # mint AUTH_SECRET
npx @passwordless-auth/cli schema     # print the SQL
```

> **Pre-publish:** package scope `@passwordless-auth/*` is a placeholder — pick the
> final name, then `bun publish` each package (bun rewrites `workspace:*` to real
> versions; npm does not).

## Quick taste (core)

```ts
import { createAuth } from "@passwordless-auth/core";

const auth = createAuth({
  storage, email,                       // your adapters
  secret: env.AUTH_SECRET,
  rpID: "example.com",
  rpName: "Example",
  origin: "https://example.com",
  magicLink: { from: "auth@example.com" },
  secondFactor: "otp",                  // email code as the link's 2FA step
  allowedEmails: ["@example.com"],      // optional private gate
});

// Mount on your routes — one handler owns /api/auth/*
export default {
  async fetch(request) {
    return (await auth.handler(request)) ?? serveApp(request);
  },
};

// Anywhere in your app:
const who = await auth.getSession(request); // { session, user } | null
```

> Package scope `@passwordless-auth/*` is a placeholder — rename before publish.

## License

MIT.
