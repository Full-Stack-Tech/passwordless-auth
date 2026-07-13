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
- 📜 **Audit log** of security events (logins, passkey/2FA changes, logout-all)
  with an optional **new-device email alert** — queryable via `GET /audit`
- 🔌 Pluggable **storage** (D1 · SQLite · Postgres · KV) and **email**
  (Cloudflare Email · Resend · SMTP · Mailgun)
- 🔓 Optional, off-by-default **OAuth** (Google + GitHub) as a separate plugin —
  a convenience bootstrap, not a phishing-resistant factor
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

- The login UI is **eligibility-aware**: passkeys surface in the email field's
  **autofill** (WebAuthn conditional UI) only for devices that actually have one,
  and a returning user is led with the method they last used (a JS-readable
  `pl_last_method` hint cookie). Brand-new visitors aren't funneled into the
  passkey modal, and cancelling/closing it shows gentle guidance — never the raw
  "operation not allowed" error.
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
| `@fullstacktechnyc/passwordless-react` | ✅ built | `<AuthGate>` · `<PasswordlessLogin>` · `<TwoFactorSetup>` · `<OtpInput>` · `<OAuthButtons>` · `useAuth()` · headless `./client` |
| `@fullstacktechnyc/passwordless-oauth` | ✅ built | **Optional** OAuth login — Google + GitHub, dependency-free |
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

## Two-factor UI (React)

The login card handles the **code-entry** side of 2FA out of the box — a
segmented, paste-aware [`<OtpInput>`](packages/react/src/OtpInput.tsx) with
auto-advance, auto-submit, and (for email OTP) a resend-with-cooldown button:

```tsx
import { PasswordlessLogin, createClient } from "@fullstacktechnyc/passwordless-react";

const client = createClient({ basePath: "/api/auth" });

<PasswordlessLogin client={client} appName="Example" mfaMethod="otp" onAuthenticated={reload} />
```

For **authenticator-app enrollment**, drop in
[`<TwoFactorSetup>`](packages/react/src/TwoFactorSetup.tsx) on an authenticated
page. It fetches the secret, renders a **self-contained QR** (a dependency-free,
in-package encoder — no external QR service), offers a manual setup key, verifies
a code, then reveals single-use recovery codes:

```tsx
import { TwoFactorSetup } from "@fullstacktechnyc/passwordless-react";

<TwoFactorSetup client={client} onEnrolled={() => setDone(true)} />
```

Both are also usable headlessly via the client: `enrollTotp()`,
`confirmTotpEnrollment(code)`, `verifyOtp(code)`, `verifyTotp(code)`,
`resendOtp()`, plus the standalone `encodeQr()` / `qrToSvg()` helpers.

## OAuth (optional): Google + GitHub

> **This is a convenience, not a security upgrade.** OAuth reintroduces the one
> thing the core deliberately drops — a **third-party app registration** and a
> dependency on the provider's availability — so it ships as a **separate,
> off-by-default** package and is **not phishing-resistant**. Passkeys remain the
> recommended factor; treat "Sign in with Google/GitHub" like magic-link: a
> friendly bootstrap. It's still dependency-free (just `fetch` + WebCrypto).

Mount the plugin on core (the **only** wiring needed — it adds `/oauth/*`):

```ts
import { createAuth } from "@fullstacktechnyc/passwordless-core";
import { oauthPlugin, googleOAuth, githubOAuth } from "@fullstacktechnyc/passwordless-oauth";

const auth = createAuth({
  storage, email, secret: env.AUTH_SECRET,
  rpID: "example.com", rpName: "Example", origin: "https://example.com",
  magicLink: { from: "auth@example.com" },
  plugins: [
    oauthPlugin({
      providers: [
        googleOAuth({ clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET,
          redirectUri: "https://example.com/api/auth/oauth/google/callback" }),
        githubOAuth({ clientId: env.GITHUB_CLIENT_ID, clientSecret: env.GITHUB_CLIENT_SECRET,
          redirectUri: "https://example.com/api/auth/oauth/github/callback" }),
      ],
    }),
  ],
});
```

Add the buttons (or call `client.startOAuth("google")` yourself):

```tsx
import { OAuthButtons } from "@fullstacktechnyc/passwordless-react";
<OAuthButtons client={client} providers={["google", "github"]} />
// …or fold them into the login card:
<PasswordlessLogin client={client} appName="Example" oauthProviders={["google", "github"]} />
```

**Registering the apps** (the redirect URI must match **exactly**):

- **Google** — [Cloud Console](https://console.cloud.google.com/apis/credentials) → *Create OAuth client ID* → *Web application*. Authorized redirect URI: `https://example.com/api/auth/oauth/google/callback`. Copy the client ID/secret into `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`.
- **GitHub** — *Settings → Developer settings → [OAuth Apps](https://github.com/settings/developers) → New OAuth App*. Authorization callback URL: `https://example.com/api/auth/oauth/github/callback`. Copy the client ID/secret into `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`.

**How it stays safe:** the flow uses a signed, encrypted state cookie (CSRF) plus
**PKCE** (Google). Google's identity comes from the OIDC **`id_token`**, whose
RS256 signature is verified against Google's JWKS with `iss` / `aud` / `exp`
checked and a per-flow **`nonce`** bound to it (replay protection) — all
dependency-free via WebCrypto, no `jose`. It **only trusts a provider-verified
email** (Google's `id_token` `email_verified`, GitHub's primary *verified*
address) — which is what makes auto-linking to an existing passkey/magic-link
account safe. Your `allowedEmails` gate still applies. Every OAuth sign-in records
a `login` (method `oauth:google` / `oauth:github`) audit event, and the first link
records `oauth_linked`.

## Known limitations

Auth software should publish its sharp edges, not hide them.

The full engineering hardening list is done as of **1.0** — recovery codes,
passkey UV, open-redirect fix, sign-out-everywhere, passkey management + backup
nudge, per-IP rate limiting, **encrypted TOTP secrets at rest**, and **scheduled
expired-row cleanup** (`storage.deleteExpired(Date.now())`). An internal
[security review](SECURITY-AUDIT.md) was completed (it caught and fixed a
correctness bug in numeric-code generation).

**Residual risk — read before high-stakes production:**
- **No independent third-party audit yet.** The internal self-review is not a
  substitute ([#10](https://github.com/Full-Stack-Tech/passwordless-auth/issues/10)).
- **The default magic-link + email-OTP is one channel, two steps — not true
  two-factor.** Both land in the same inbox. For real independent-factor security
  use a **passkey** or TOTP. Availability also depends on **email deliverability**.
- **Per-IP rate limiting trusts your proxy** to set `cf-connecting-ip` /
  `x-forwarded-for`; a directly-exposed origin lets clients spoof it. No
  progressive account lockout yet; counters are non-atomic under heavy load.
- CSRF defense is `SameSite=Lax` cookies only.
- The **audit log** records events best-effort (a storage hiccup never fails a
  login) and requires a storage adapter that implements it — the bundled SQL and
  in-memory adapters do; custom adapters opt in. It has no built-in retention
  sweep; call `storage.deleteAuthEventsBefore(ts)` on your own schedule.

See [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) for the full review. Contributions
welcome (AGPL).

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
