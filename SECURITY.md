# Security Policy

passwordless-auth is authentication software — bugs here can put real people at risk,
including the least technical among us. We take reports seriously and act fast.

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Instead, either:

- Use GitHub's **[Private Vulnerability Reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)**
  on this repository (Security → Report a vulnerability), or
- Email **questions@titansecuretech.com** with `passwordless-auth SECURITY` in the subject.

Include: affected package(s) and version, a description, reproduction steps or a
proof of concept, and the impact you foresee. Encrypted mail welcome — ask for a
key if you need one.

### What to expect

| Stage | Target |
| --- | --- |
| Acknowledgement of your report | within 72 hours |
| Initial assessment + severity | within 7 days |
| Fix or mitigation plan | communicated as soon as it's understood |
| Coordinated disclosure | after a fix ships, credit to you unless you prefer otherwise |

We support **coordinated disclosure** and will not pursue legal action against
good-faith research that respects users' privacy, avoids data destruction, and
does not degrade service for others.

## Scope

In scope: the `@fullstacktechnyc/passwordless-*` packages in this repository (core, storage, email,
react, gateway, cli) and the example apps as they demonstrate integration.

Out of scope: vulnerabilities in third-party dependencies (report those upstream;
tell us too if we should pin/patch), and misconfigurations in someone else's
deployment that aren't caused by an insecure default here.

## Supported versions

Until 1.0, security fixes land on the latest `0.x` release line. Pin exact
versions in production and watch releases.

## Design stance

We treat **phishing resistance** as a first-class property, not an afterthought —
see the "Security model" section of the [README](README.md). Passkeys (WebAuthn)
are the strong, phishing-resistant factor; magic links and email codes are
convenience factors that are relay-phishable. Reports that improve the strong
path, or that help move users onto it, are especially welcome.

## Authentication error hygiene

Failure reasons belong in **your logs, not in the client response.** To the
caller, authentication is deliberately close to binary: it worked or it didn't.
Detail on identity-proving paths is an account-enumeration and brute-force
oracle, so we keep it out of the wire on purpose:

- **Identity-proving steps** (email entry, passkey authentication, "does this
  account exist") return generic outcomes. `magic-link/start` always responds
  `{ok:true}` regardless of whether the address exists or is allow-listed;
  `recovery/redeem` funnels every failure through one message; a valid passkey
  blocked by the allow-list is, by default, **indistinguishable from a failed
  authentication**.
- **Post-first-factor steps** (the email-OTP / TOTP 2FA screen, where a pending
  session already exists) may be more specific — "that code didn't match",
  "expired", "too many attempts" — because the actor has already proven partial
  identity. This is good UX and not an anonymous-enumeration surface.
- **Config / boot errors** are fully detailed; they're for the developer, not an
  attacker at runtime.
- Error **codes** (`bad_request`, `invalid_token`, `rate_limited`, `not_allowed`,
  …) are stable and coarse so clients can branch on them without a prose leak.

**`revealAllowlistDenial` (default `false`).** If you'd rather show a real,
allow-listed-but-blocked user a friendly "ask an admin" message than treat them
like a failed login, opt in with `revealAllowlistDenial: true`. Understand the
tradeoff: it lets a caller learn that a specific credential/account is
real-but-blocked. Leave it off for public-facing deployments.

**Known residual — timing.** Even with identical response bodies,
`magic-link/start` does *more work* for an allowed address (a DB write + an email
send) than for a denied one, so response **timing** can still hint at
membership. True constant-time handling across that boundary is not yet
implemented; treat the allow-list as a convenience gate, not a secret.
