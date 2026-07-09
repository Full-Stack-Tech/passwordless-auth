# Internal Security Review

**Scope:** `@fullstacktechnyc/passwordless-*` at v1.0.0 — auth core, WebAuthn
ceremonies, session handling, magic-link/OTP, TOTP, recovery codes, rate
limiting, and the forward-auth gateway.

**Reviewer:** internal (project author + AI pair). **This is a self-review, NOT
an independent third-party audit** — see "Residual risk" below.

## Method

Line-by-line read of the security-critical paths plus behavioral tests exercising
each flow end-to-end (magic-link→OTP→session, passkey register/authenticate with a
virtual authenticator, recovery redeem, TOTP enroll/verify, rate limiting) against
real runtimes (Cloudflare Workers + D1, PostgreSQL 17, in-memory).

## Findings & resolutions

| Severity | Finding | Resolution |
| --- | --- | --- |
| **High** | `randomNumericCode(digits)` dead-locked (infinite loop) for `digits ≥ 10` — `10^digits` overflowed the 32-bit rejection-sampling window, so `limit` became 0. Reached via TOTP recovery-code generation. | Rewritten to per-byte rejection sampling; unbiased and correct for any length. Regression-tested. |
| Info | Passkeys were accepted without required user verification. | Now `userVerification: "required"` by default (configurable). |
| Info | Open-redirect via the gateway `rd` parameter. | `rd` validated same-site before redirect. |
| Info | TOTP seeds stored in plaintext. | Encrypted at rest (AES-GCM, key derived from the app secret). |
| Info | No account recovery path. | Single-use, hashed recovery codes added. |

## Verified properties

- **Secrets are never stored raw:** sessions, magic-link tokens, email OTPs, and
  recovery codes are stored only as SHA-256 hashes; TOTP seeds are AES-GCM
  ciphertext. All comparisons are constant-time.
- **Single-use + attempt-capped + expiring** verification records; **no session
  fixation** (a fresh session id is minted on every login).
- **No account enumeration** on magic-link start or recovery redeem.
- **Phishing resistance:** passkeys are origin-bound with UV required; email
  factors are clearly documented as convenience, not phishing-resistant.
- **CSRF:** state-changing routes require the `HttpOnly`/`Secure`/`SameSite=Lax`
  session cookie, which browsers withhold from cross-site POSTs.

## Residual risk (know before you deploy)

- **No independent third-party audit yet.** This self-review is not a substitute.
  Commission an external review before high-stakes production ([#10](https://github.com/Full-Stack-Tech/passwordless-auth/issues/10)).
- **Per-IP rate limiting trusts your proxy.** The client IP is read from
  `cf-connecting-ip` / `x-forwarded-for`. Only meaningful if a trusted proxy
  (e.g. Cloudflare) sets it — a directly-exposed origin lets clients spoof it.
- **The default 2FA is one channel** (magic-link + email code, same inbox). Use a
  passkey or TOTP for real independent-factor security.
- **Rate-limit counters are read-then-write** (not atomic); a burst can slightly
  exceed the limit.
- **Unencrypted TOTP seeds from before v1.0** (if any) remain readable until
  re-enrollment; new enrollments are encrypted.

Report vulnerabilities per [SECURITY.md](SECURITY.md).
