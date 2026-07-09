// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useMemo, useState, type CSSProperties } from "react";
import type { PasswordlessClient, TotpEnrollment } from "./client.js";
import { encodeQr } from "./qr.js";
import { OtpInput } from "./OtpInput.js";

export interface TwoFactorSetupProps {
  client: PasswordlessClient;
  /** Accent colour for buttons/QR. */
  accent?: string;
  /** QR size in px (default 200). */
  qrSize?: number;
  /** Called once TOTP is active on the account. */
  onEnrolled?: () => void;
  /** Called if the user backs out before finishing. */
  onCancel?: () => void;
}

type Phase = "loading" | "scan" | "recovery" | "error";

// Authenticator-app (TOTP) enrollment, end to end: fetches the secret, renders a
// scannable QR (self-contained — no external QR service), offers the key for
// manual entry, verifies a code, then reveals single-use recovery codes to save.
export function TwoFactorSetup(props: TwoFactorSetupProps) {
  const accent = props.accent ?? "#0f172a";
  const [phase, setPhase] = useState<Phase>("loading");
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showKey, setShowKey] = useState(false);
  const [copied, setCopied] = useState(false);

  // Kick off enrollment on mount.
  useEffect(() => {
    let live = true;
    props.client
      .enrollTotp()
      .then((e) => {
        if (!live) return;
        setEnrollment(e);
        setPhase("scan");
      })
      .catch((e) => {
        if (!live) return;
        setError(e instanceof Error ? e.message : "Couldn't start 2FA setup.");
        setPhase("error");
      });
    return () => {
      live = false;
    };
  }, [props.client]);

  const onVerify = async (value: string) => {
    setBusy(true);
    setError(null);
    try {
      await props.client.confirmTotpEnrollment(value);
      setPhase("recovery");
    } catch (e) {
      setError(e instanceof Error ? e.message : "That code didn't match. Try again.");
      setCode("");
    } finally {
      setBusy(false);
    }
  };

  const copyCodes = async () => {
    if (!enrollment) return;
    try {
      await navigator.clipboard.writeText(enrollment.recoveryCodes.join("\n"));
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* clipboard blocked; codes are still visible to copy manually */
    }
  };

  return (
    <div style={S.card}>
      {phase === "loading" && <p style={S.muted}>Setting up two-factor authentication…</p>}

      {phase === "error" && (
        <>
          <div style={S.error}>{error}</div>
          {props.onCancel && (
            <button style={{ ...S.btn, ...S.outline }} onClick={props.onCancel}>
              Close
            </button>
          )}
        </>
      )}

      {phase === "scan" && enrollment && (
        <>
          <h3 style={S.h3}>Scan with your authenticator app</h3>
          <p style={S.muted}>
            Open Google Authenticator, 1Password, or any TOTP app and scan this code.
          </p>
          <QrImage uri={enrollment.uri} size={props.qrSize ?? 200} accent={accent} />

          <button style={S.linkBtn} onClick={() => setShowKey((v) => !v)}>
            {showKey ? "Hide setup key" : "Can't scan? Enter a key instead"}
          </button>
          {showKey && (
            <code style={S.key} aria-label="Manual setup key">
              {enrollment.secret.replace(/(.{4})/g, "$1 ").trim()}
            </code>
          )}

          <p style={{ ...S.muted, marginTop: 18 }}>Then enter the 6-digit code it shows:</p>
          {error && <div style={S.error}>{error}</div>}
          <OtpInput
            value={code}
            onChange={setCode}
            onComplete={onVerify}
            disabled={busy}
            autoFocus
            accent={accent}
            ariaLabel="Authenticator code"
          />
          <button
            style={{ ...S.btn, background: accent, color: "#fff" }}
            disabled={busy || code.length < 6}
            onClick={() => onVerify(code)}
          >
            {busy ? "Verifying…" : "Turn on 2FA"}
          </button>
          {props.onCancel && (
            <button style={S.linkBtn} onClick={props.onCancel} disabled={busy}>
              Cancel
            </button>
          )}
        </>
      )}

      {phase === "recovery" && enrollment && (
        <>
          <h3 style={S.h3}>✓ Two-factor is on</h3>
          <p style={S.muted}>
            Save these recovery codes somewhere safe. Each works once if you lose your
            authenticator — they’re your only way back in.
          </p>
          <div style={S.codes}>
            {enrollment.recoveryCodes.map((c) => (
              <code key={c} style={S.codeItem}>
                {c}
              </code>
            ))}
          </div>
          <button style={{ ...S.btn, ...S.outline }} onClick={copyCodes}>
            {copied ? "Copied ✓" : "Copy codes"}
          </button>
          <button
            style={{ ...S.btn, background: accent, color: "#fff" }}
            onClick={() => props.onEnrolled?.()}
          >
            I’ve saved my codes — done
          </button>
        </>
      )}
    </div>
  );
}

// Renders the otpauth URI as an inline SVG QR. Falls back to a plain message if
// the payload somehow exceeds our encoder's capacity (the setup key above still
// works in that case).
function QrImage({ uri, size, accent }: { uri: string; size: number; accent: string }) {
  const svg = useMemo(() => {
    try {
      const qr = encodeQr(uri);
      const quiet = 4;
      const dim = qr.size + quiet * 2;
      let path = "";
      for (let r = 0; r < qr.size; r++)
        for (let c = 0; c < qr.size; c++)
          if (qr.modules[r]?.[c]) path += `M${c + quiet} ${r + quiet}h1v1h-1z`;
      return { dim, path };
    } catch {
      return null;
    }
  }, [uri]);

  if (!svg) {
    return <p style={S.muted}>Use the setup key below to add this account manually.</p>;
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${svg.dim} ${svg.dim}`}
      shapeRendering="crispEdges"
      style={S.qr}
      role="img"
      aria-label="TOTP QR code"
    >
      <rect width={svg.dim} height={svg.dim} fill="#fff" />
      <path d={svg.path} fill={accent} />
    </svg>
  );
}

const S: Record<string, CSSProperties> = {
  card: {
    width: "100%",
    maxWidth: 380,
    margin: "0 auto",
    background: "#fff",
    borderRadius: 16,
    padding: "1.75rem",
    boxSizing: "border-box",
    textAlign: "center",
    fontFamily: "system-ui,-apple-system,Segoe UI,Roboto,sans-serif",
    color: "#0f172a",
  },
  h3: { margin: "0 0 6px", fontSize: 18, fontWeight: 700 },
  muted: { margin: "0 0 4px", color: "#64748b", fontSize: 14, lineHeight: 1.5 },
  qr: { margin: "16px auto 8px", display: "block", borderRadius: 8, border: "1px solid #e2e8f0", padding: 8 },
  key: {
    display: "block",
    margin: "10px 0",
    padding: "10px 12px",
    background: "#f8fafc",
    border: "1px solid #e2e8f0",
    borderRadius: 8,
    fontFamily: "ui-monospace,SFMono-Regular,Menlo,monospace",
    fontSize: 15,
    letterSpacing: "0.08em",
    wordBreak: "break-all",
  },
  codes: {
    display: "grid",
    gridTemplateColumns: "1fr 1fr",
    gap: 8,
    margin: "14px 0",
    padding: "12px",
    background: "#f8fafc",
    border: "1px solid #e2e8f0",
    borderRadius: 10,
  },
  codeItem: {
    fontFamily: "ui-monospace,SFMono-Regular,Menlo,monospace",
    fontSize: 14,
    color: "#0f172a",
    letterSpacing: "0.03em",
  },
  btn: {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    width: "100%",
    padding: ".75rem 1rem",
    borderRadius: 10,
    border: "1px solid transparent",
    fontSize: 15,
    fontWeight: 600,
    cursor: "pointer",
    marginTop: 10,
    boxSizing: "border-box",
  },
  outline: { background: "#fff", color: "#1f2937", border: "1px solid #e2e8f0" },
  linkBtn: {
    display: "inline-block",
    background: "none",
    border: "none",
    color: "#64748b",
    fontSize: 13,
    cursor: "pointer",
    marginTop: 10,
    textDecoration: "underline",
  },
  error: {
    background: "#fff7ed",
    border: "1px solid #fed7aa",
    color: "#c2410c",
    borderRadius: 10,
    padding: ".7rem .9rem",
    fontSize: 13,
    margin: "10px 0",
    textAlign: "left",
  },
};
