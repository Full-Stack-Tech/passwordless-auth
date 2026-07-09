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

## Security model — phishing resistance

Not all "passwordless" is equal, and pretending otherwise gets people hurt. passwordless-auth
is explicit about which factor actually protects you:

| Factor | Phishing-resistant? | Why |
| --- | --- | --- |
| 🔑 **Passkey (WebAuthn)** | ✅ **Yes** | The credential is bound to your site's origin and signed in hardware. A fake look-alike site **cannot** relay it — the browser refuses. There is no secret a human can be tricked into typing. |
| ✉️ **Magic link** | ⚠️ Convenience | Kills password reuse, but a convincing site can proxy the link. Relay-phishable. |
| 🔢 **Email OTP (2FA)** | ⚠️ Convenience | Same: a phishing page can ask a victim to paste the code. |
| 📱 **TOTP (authenticator)** | ⚠️ Convenience | Stronger than SMS, still relay-phishable. |

**How passwordless-auth lives this, not just documents it:**

- The login UI is **passkey-first** — the passkey button leads; email is the fallback.
- After someone bootstraps via a magic link, `<PasskeyNudge>` (or the
  `hasPasskey` flag on `/session`) prompts them, once, to **graduate onto a
  passkey** — the single biggest protection for less-technical users.
- Treat email as the **bootstrap / recovery** path and passkeys as the **factor**.
  A passkey with user verification is a strong single factor, so passkey logins
  skip the extra email code entirely.

If you're protecting people who are vulnerable to phishing, get them onto a
passkey. Everything above nudges in that direction on purpose. See
[`SECURITY.md`](SECURITY.md) to report issues.

## Packages

| Package | Status | Purpose |
| --- | --- | --- |
| `@fullstacktechnyc/passwordless-core` | ✅ built | Runtime-agnostic engine + Fetch handler |
| `@fullstacktechnyc/passwordless-storage-sql` | ✅ built | D1 · `node:sqlite` · `bun:sqlite` · **Postgres** drivers |
| `@fullstacktechnyc/passwordless-email` | ✅ built | Cloudflare Email · Resend · Mailgun |
| `@fullstacktechnyc/passwordless-email-smtp` | ✅ built | SMTP (nodemailer), Node-only |
| `@fullstacktechnyc/passwordless-react` | ✅ built | `<AuthGate>` · `<PasswordlessLogin>` · `useAuth()` · headless `./client` |
| `@fullstacktechnyc/passwordless-gateway` | ✅ built | Caddy/nginx/Traefik forward-auth server |
| `@fullstacktechnyc/passwordless-cli` | ✅ built | `passwordless-auth init` · `secret` · `schema` |

Examples: [`examples/worker-d1`](examples/worker-d1) (Cloudflare Worker on D1) ·
[`examples/homelab-gateway`](examples/homelab-gateway) (Caddy forward-auth SSO).

Every flow is verified on real runtimes: magic-link → email-OTP → session and
passkey register + usernameless login (Workers+D1 via curl; passkeys via a
Playwright virtual authenticator); the gateway's `/verify` + JWT; and the full
flow against **real PostgreSQL 17**. **12 tests, all green.**

## Scaffold a project

```bash
npx @fullstacktechnyc/passwordless-cli init --target worker --storage d1 --email cloudflare
npx @fullstacktechnyc/passwordless-cli secret     # mint AUTH_SECRET
npx @fullstacktechnyc/passwordless-cli schema     # print the SQL
```

> **Pre-publish:** `bun publish` each package (bun rewrites `workspace:*` to real
> versions; npm does not).

## Quick taste (core)

```ts
import { createAuth } from "@fullstacktechnyc/passwordless-core";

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

## Known limitations

Auth software should publish its sharp edges, not hide them.

**Fixed in `v0.2`:** account **recovery codes** (`/recovery/generate` · `/redeem`),
passkeys now **require user verification** by default, the gateway **validates the
`rd` return-URL** (open-redirect closed), and **"sign out everywhere"**
(`/logout-all`).

**Still true (weigh before trusting with vulnerable users):**
- **The default magic-link + email-OTP is one channel, two steps — not true
  two-factor.** Both land in the same inbox. It stops password reuse; it is not
  independent-factor security. For a real second factor use a **passkey** or TOTP.
  Login availability also depends on **email deliverability**.
- **Rate limiting is thin** — magic-link/recovery only, per-identifier, non-atomic;
  no IP throttle or brute-force lockout ([#6](https://github.com/Full-Stack-Tech/passwordless-auth/issues/6)).
- **TOTP secrets are stored unencrypted** at rest; recovery codes are hashed
  ([#8](https://github.com/Full-Stack-Tech/passwordless-auth/issues/8)).
- No passkey management UI (list/delete) yet ([#2](https://github.com/Full-Stack-Tech/passwordless-auth/issues/2)),
  no audit log ([#9](https://github.com/Full-Stack-Tech/passwordless-auth/issues/9)),
  no expired-row cleanup ([#7](https://github.com/Full-Stack-Tech/passwordless-auth/issues/7)).
- CSRF defense is `SameSite=Lax` cookies only.
- **`v0.2.0`, not yet independently audited** ([#10](https://github.com/Full-Stack-Tech/passwordless-auth/issues/10)).
  Clean-room and test-verified, but young.

Tracked in the [**v0.2 hardening milestone**](https://github.com/Full-Stack-Tech/passwordless-auth/milestones).
Contributions welcome (AGPL).

**If you get locked out:** use a **passkey** (works without email), else request a
new **magic link**, else redeem a **recovery code**; if you've lost all three, a
site operator must reset the account.

## License

**GNU AGPL-3.0-or-later** — passwordless-auth is [free software](https://www.gnu.org/philosophy/free-sw.html),
100% and forever. Use it, study it, self-host it, modify it, share it.

The Affero clause is the whole point: if you run a **modified** version as a
network service, you must offer your changes to its users under the same license.
Improve passwordless-auth and the community gets the improvements back — nobody takes it,
forks it into a private SaaS, and gives nothing in return. No dual license, no
commercial exception, no "open core." Everyone gets the same four freedoms.
