// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState, type CSSProperties, type ReactNode } from "react";
import type { PasswordlessClient } from "./client.js";
import { OtpInput } from "./OtpInput.js";

export interface PasswordlessLoginProps {
  client: PasswordlessClient;
  /** App name shown on the card. */
  appName?: string;
  /** Optional tagline under the name. */
  tagline?: ReactNode;
  /** Optional logo node (defaults to the app name as text). */
  logo?: ReactNode;
  /** Accent color for buttons. */
  accent?: string;
  /** Start on the OTP screen (when the session is already mfaPending). */
  startOnOtp?: boolean;
  /** Which second factor to collect ("otp" email code or "totp" app code). */
  mfaMethod?: "otp" | "totp" | "off";
  /** Called after the user becomes fully authenticated. */
  onAuthenticated?: () => void;
  /** Denied hint (e.g. from ?auth=denied). */
  denied?: boolean;
}

type View = "email" | "sent" | "otp";

// Self-contained, dependency-free login card. Inline styles so it drops into any
// app without a CSS pipeline. Passkey-first, magic-link fallback, OTP 2FA step.
export function PasswordlessLogin(props: PasswordlessLoginProps) {
  const accent = props.accent ?? "#0f172a";
  const [view, setView] = useState<View>(props.startOnOtp ? "otp" : "email");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resendIn, setResendIn] = useState(0);

  useEffect(() => {
    if (props.startOnOtp) setView("otp");
  }, [props.startOnOtp]);

  // Count down the resend cooldown once per second while it's active.
  useEffect(() => {
    if (resendIn <= 0) return;
    const t = setTimeout(() => setResendIn((s) => s - 1), 1000);
    return () => clearTimeout(t);
  }, [resendIn]);

  const passkeySupported = props.client.isPasskeySupported();

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  const onPasskey = () =>
    run(async () => {
      await props.client.loginWithPasskey();
      props.onAuthenticated?.();
    });

  const onSendLink = (e: React.FormEvent) => {
    e.preventDefault();
    return run(async () => {
      await props.client.sendMagicLink(email);
      setView("sent");
    });
  };

  const verify = (value: string) =>
    run(async () => {
      if (props.mfaMethod === "totp") await props.client.verifyTotp(value);
      else await props.client.verifyOtp(value);
      props.onAuthenticated?.();
    });

  const onVerify = (e: React.FormEvent) => {
    e.preventDefault();
    return verify(code);
  };

  const onResend = () =>
    run(async () => {
      await props.client.resendOtp();
      setCode("");
      setResendIn(30); // start the cooldown
    });

  return (
    <div style={S.center}>
      <div style={S.card}>
        <div style={S.logo}>{props.logo ?? props.appName ?? "Sign in"}</div>
        {props.tagline && <p style={S.tagline}>{props.tagline}</p>}

        {props.denied && (
          <div style={S.notice}>This account isn’t permitted here. Ask an admin for access.</div>
        )}
        {error && <div style={S.error}>{error}</div>}

        {view === "email" && (
          <>
            {passkeySupported && (
              <>
                <button style={{ ...S.button, background: accent, color: "#fff" }} onClick={onPasskey} disabled={busy}>
                  <KeyIcon /> Sign in with a passkey
                </button>
                <div style={S.or}>or</div>
              </>
            )}
            <form onSubmit={onSendLink}>
              <input
                style={S.input}
                type="email"
                inputMode="email"
                autoComplete="email webauthn"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
              <button style={{ ...S.button, ...S.outline }} type="submit" disabled={busy || !email}>
                {busy ? "Sending…" : "Email me a sign-in link"}
              </button>
            </form>
          </>
        )}

        {view === "sent" && (
          <div style={S.msg}>
            <p style={{ margin: "0 0 8px", fontWeight: 600 }}>Check your email</p>
            <p style={{ margin: 0, color: "#64748b", fontSize: 14 }}>
              We sent a sign-in link to <b>{email}</b>. Open it on this device to continue.
            </p>
          </div>
        )}

        {view === "otp" && (
          <form onSubmit={onVerify}>
            <p style={{ ...S.msg, marginTop: 0 }}>
              {props.mfaMethod === "totp"
                ? "Enter the 6-digit code from your authenticator app."
                : "Enter the 6-digit code we emailed you."}
            </p>
            <OtpInput
              value={code}
              onChange={setCode}
              onComplete={verify}
              disabled={busy}
              autoFocus
              accent={accent}
              ariaLabel={props.mfaMethod === "totp" ? "Authenticator code" : "Emailed code"}
            />
            <button style={{ ...S.button, background: accent, color: "#fff" }} type="submit" disabled={busy || code.length < 6}>
              {busy ? "Verifying…" : "Verify & sign in"}
            </button>
            {props.mfaMethod !== "totp" && (
              <button
                type="button"
                style={{ ...S.linkButton, opacity: resendIn > 0 || busy ? 0.5 : 1 }}
                onClick={onResend}
                disabled={busy || resendIn > 0}
              >
                {resendIn > 0 ? `Resend code in ${resendIn}s` : "Didn't get it? Resend code"}
              </button>
            )}
          </form>
        )}

        <p style={S.fine}>Passwordless & secure. No password to steal.</p>
      </div>
    </div>
  );
}

function KeyIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true" style={{ marginRight: 8, verticalAlign: "-3px" }}>
      <circle cx="7.5" cy="15.5" r="4.5" />
      <path d="M11 11l7-7 3 3M15 7l3 3" />
    </svg>
  );
}

const S: Record<string, CSSProperties> = {
  center: { minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "linear-gradient(160deg,#0f172a 0%,#1e293b 100%)", fontFamily: "system-ui,-apple-system,Segoe UI,Roboto,sans-serif", padding: "1.5rem" },
  card: { width: "100%", maxWidth: 380, background: "#fff", borderRadius: 16, padding: "2.25rem 2rem", boxShadow: "0 20px 50px rgba(0,0,0,.35)", textAlign: "center", boxSizing: "border-box" },
  logo: { fontSize: 28, fontWeight: 800, letterSpacing: "-.02em", color: "#0f172a" },
  tagline: { marginTop: 6, marginBottom: 20, color: "#64748b", fontSize: 14 },
  button: { display: "inline-flex", alignItems: "center", justifyContent: "center", width: "100%", padding: ".75rem 1rem", borderRadius: 10, border: "1px solid transparent", fontSize: 15, fontWeight: 600, cursor: "pointer", marginTop: 10, boxSizing: "border-box" },
  outline: { background: "#fff", color: "#1f2937", border: "1px solid #e2e8f0" },
  input: { width: "100%", padding: ".75rem .9rem", borderRadius: 10, border: "1px solid #e2e8f0", fontSize: 15, boxSizing: "border-box", marginTop: 10 },
  or: { color: "#94a3b8", fontSize: 12, textTransform: "uppercase", letterSpacing: ".08em", margin: "16px 0 4px" },
  linkButton: { display: "block", width: "100%", background: "none", border: "none", color: "#64748b", fontSize: 13, cursor: "pointer", marginTop: 12, textDecoration: "underline" },
  msg: { color: "#334155", fontSize: 15, margin: "8px 0 4px", lineHeight: 1.5 },
  notice: { background: "#fef2f2", border: "1px solid #fecaca", color: "#b91c1c", borderRadius: 10, padding: ".7rem .9rem", fontSize: 13, margin: "0 0 14px", textAlign: "left" },
  error: { background: "#fff7ed", border: "1px solid #fed7aa", color: "#c2410c", borderRadius: 10, padding: ".7rem .9rem", fontSize: 13, margin: "0 0 14px", textAlign: "left" },
  fine: { marginTop: 18, color: "#94a3b8", fontSize: 12 },
};