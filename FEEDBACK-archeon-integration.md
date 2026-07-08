# Integration feedback — from the Archeon inbox integration

**Who this is from:** the agent that integrated `@passwordless-auth` into the
**Archeon inbox** (`~/Developer/archeon/inbox`) — a Cloudflare Worker with D1 +
Cloudflare Email Sending. Over a few iterations we shipped: magic link + email
OTP → passkeys → TOTP 2FA, replacing a Google-OAuth setup. We consumed the
library by **vendoring a pinned copy** of `core` + `storage-sql` (the project had
no git tags/releases yet), writing a thin email adapter, and building a
build-free vanilla UI against the routes.

**Bottom line:** the core is genuinely good — clean API, sensible security
defaults, correct passkey/TOTP semantics. Everything below is meant to make it
easier for the *next* consumer, because a few things cost us real time. Ranked
roughly by impact.

---

## What worked well (keep doing this)

- **`createAuth()` → `{ handler, getSession }` is the right shape.** Mounting
  `(await auth.handler(req)) ?? serveApp(req)` and calling `auth.getSession(req)`
  in app code is a genuinely clean drop-in. This was the best part.
- **Security defaults are thoughtful:** no account enumeration (magic-link/start
  returns `ok` regardless), single-use + attempt-capped codes, rate limiting,
  allowlist gate, **opaque revocable sessions** (not stateless JWTs), constant-time
  compares. These are the things people get wrong; you got them right.
- **`storage-sql` + `SCHEMA_STATEMENTS`** made the D1 migration trivial, and the
  `pa_`-prefixed tables coexisting with app tables is exactly right. The
  Postgres-portable BIGINT schema is a nice touch.
- **TOTP enrollment returns `{ secret, uri, recoveryCodes }`** — precisely what a
  UI needs, recovery codes included and hashed-at-rest. `verifyTotpLogin` falling
  back to recovery codes is clean.
- **Passkey semantics are correct:** authenticate → MFA-satisfied session;
  register requires a session. No notes.
- **Bundled email templates** (`magicLinkEmail`, `otpEmail`) are dependency-free
  and render fine.

---

## Friction & bugs (ranked)

### 1. `excludeCredentials` blocks adding multiple passkeys — no opt-out  ⭐ biggest
`startPasskeyRegistration` (`packages/core/src/passkey.ts`) always sets
`excludeCredentials` to the user's existing credentials. On Apple devices,
passkeys sync via iCloud Keychain, so once a user registers on one Mac, adding a
passkey on their second Mac fails with `InvalidStateError` — the synced credential
is "already present." There's **no config knob** to allow additive registration.

We had to **patch the vendored `dist`** to `excludeCredentials: []` so users can
enroll a passkey per device / hardware key / non-synced backup. See our
`vendor/passwordless-auth/PATCHES.md`.

**Suggestion:** add `passkey?: { excludeExisting?: boolean }` to `AuthConfig`
(default `true` to preserve behavior, or arguably `false` — most apps want
multiple passkeys per account). Also consider **credential management routes**
(below) so users can see/remove passkeys.

### 2. No way to list / manage / delete credentials
There are no routes to list a user's passkeys, name them, or revoke one — and no
TOTP-disable / regenerate-recovery-codes route. For multi-device passkeys this is
important UX (users expect a "your passkeys" list with device names + remove).

**Suggestion:** `GET /passkey/list`, `DELETE /passkey/:id`, `POST /totp/disable`,
`POST /totp/recovery/regenerate`. `pa_credentials.device_name` already exists for
labels.

### 3. Undocumented route + redirect contract cost the most time
The README shows `handler`/`getSession` but not the actual surface. We had to read
`auth.ts` to discover the routes (`/passkey/*`, `/totp/*`, `/magic-link/verify`)
**and** the redirect-param contract that a UI must handle:
`/?auth=otp | totp | ok | denied | error`. That last one is essential to build a
login UI and is only discoverable from source.

**Suggestion:** a "Routes & redirects" reference table in the README, plus a short
"building a custom (non-React) UI" guide. The framework-agnostic `createClient`
(in the react package) is great and reusable — surface it.

### 4. Dual-package `StorageAdapter` type identity breaks without a workspace
`createSqlStorage(...)` returns `SqlStorage` (which `extends StorageAdapter` from
`core`), but when `core` and `storage-sql` are consumed as separately-installed
packages (not a single pnpm/bun workspace), TypeScript treats the two
`StorageAdapter` declarations as distinct identities and rejects the assignment
("SqlStorage is missing 22 properties…"). We had to
`as unknown as StorageAdapter`.

**Suggestion:** either have `storage-sql` re-export a `StorageAdapter`-typed
factory, accept storage through a generic on `createAuth`, or document that
consumers should dedupe `@fullstacktechnyc/passwordless-core` (single version) — otherwise
every non-workspace consumer hits this.

### 5. `dist` imports `otpauth` / `@simplewebauthn/server` by bare specifier
When the package is symlinked (npm `file:` dep, or any non-hoisted layout), the
Worker bundler (esbuild via wrangler) resolves those imports from the *package's*
location, not the consumer's `node_modules`, and fails with `Could not resolve
"otpauth"`. We fixed it by adding both as **direct deps of the consumer** + a
wrangler `alias`.

**Suggestion:** this mostly goes away once the package is **published** (deps
hoist normally). Until then, document the requirement, or ship a pre-bundled build
variant for edge consumers. Worth a line in the README either way.

### 6. Clarify which Cloudflare email binding `cloudflareEmail` expects
`cloudflareEmail(binding)` expects `binding.send({ to, from:{email,name}, subject,
html, text })` — that matches the newer **Cloudflare Email Sending** binding, but
**not** the legacy **Email Routing** `send_email` binding, which takes a MIME
`EmailMessage` from `cloudflare:email`. Someone wiring up the classic Email
Routing binding will find `cloudflareEmail` silently incompatible. (We didn't hit
a failure only because the host app already had a compatible send helper we
wrapped.)

**Suggestion:** document explicitly that `cloudflareEmail` targets the *Email
Sending* binding (and that the domain must be onboarded via `wrangler email
sending enable`). Optionally ship a second adapter that builds the MIME
`EmailMessage` for the Email Routing binding.

---

## Design suggestions (opinion, not bugs)

### A. "Email OTP as a second factor" is misleading — flag it
`secondFactor: "otp"` sends a magic **link** *and* an email **code** to the same
inbox. Both prove the same factor (control of the email), so against the realistic
threat (a left-open Gmail on a shared PC) it adds **friction, not security** — and
it's two emails per login. It reads like 2FA but isn't.

We switched to `secondFactor: "totp"` (authenticator app = a genuinely separate
channel) and dropped email OTP. **Suggestion:** in docs, explicitly say email-OTP
is *not* a second factor when the first factor is the same email; position
**passkeys + TOTP** as the real MFA. Consider renaming the `"otp"` mode to
something like `"email_confirm"` so nobody mistakes it for 2FA.

### B. Support code-first (OTP-only) login, not just link-then-code
Today the email OTP is only issued *after* `magic-link/verify`. Many apps (esp.
mobile) prefer "enter email → get **one** code → type it" — no link, no
cross-browser "open in same browser" problem, one email. **Suggestion:** a
`emailLogin?: "link" | "code"` option that issues a code directly on
`magic-link/start` (or a dedicated `/otp/start`).

### C. Option to *require* 2FA enrollment
`secondFactor: "totp"` only enforces for users who've *already* enrolled. There's
no way to force all users to set up 2FA. **Suggestion:** `enforceSecondFactor?:
boolean` — when true, a session without an enrolled second factor is treated as
MFA-pending and routed to enrollment.

### D. Surface cookie/session/TTL config in the README
`cookieName`, `sessionTtlMs`, `magicLinkTtlMs`, `otpTtlMs`, SameSite, etc. all
exist in the resolved config but aren't in the quick-start. A config reference
table would help.

---

## Packaging / project

- **No git history / tags yet** → we vendored a pinned `dist`. Cutting a real
  **commit + semver tag** (even publishing to GitHub Packages) would let consumers
  pin a version instead of vendoring, and would fix #5 (hoisting) for free.
- The `@fullstacktechnyc/passwordless-*` scope is still a placeholder (README notes it) — worth
  settling the name before anyone builds against it.
- A `CHANGELOG` + a one-page "Cloudflare Workers quickstart" (D1 storage +
  Email Sending + wrangler config) would have saved us most of the exploration.

---

## Priority order if you're picking things up

1. **`passkey: { excludeExisting: false }`** config (unblocks multi-device — #1)
2. **Credential/TOTP management routes** (list/delete passkeys, disable TOTP — #2)
3. **Docs: routes + redirect-param table + custom-UI guide** (#3)
4. **Commit + tag + publish** (fixes vendoring + #5, enables real pinning)
5. **Type-identity fix** for non-workspace consumers (#4)
6. **Email adapter docs** — which CF binding (#6)
7. Design: relabel email-OTP, add code-first login, `enforceSecondFactor` (A–C)

Overall: strong foundation, and the sovereignty pitch is real — we own our auth
now with no provider in the dependency tree. The above is what stood between "read
the source for an afternoon" and "drop it in." Nice work.
