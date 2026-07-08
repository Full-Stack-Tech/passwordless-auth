// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState, type CSSProperties } from "react";
import type { PasswordlessClient, PublicUser } from "./client.js";

export interface PasskeyNudgeProps {
  client: PasswordlessClient;
  /** The authenticated user (from useAuth().user). */
  user: Pick<PublicUser, "hasPasskey"> | null;
  /** Called after a passkey is successfully added (refresh the session). */
  onAdded?: () => void;
  accent?: string;
}

// A gentle, dismissible prompt shown to signed-in users who authenticated via a
// magic link but have NO passkey yet. Passkeys are phishing-resistant; magic
// links and email codes are relay-phishable. Graduating people onto a passkey is
// the single biggest protection for less-technical users — so we ask, once.
export function PasskeyNudge(props: PasskeyNudgeProps) {
  const accent = props.accent ?? "#0f172a";
  const [busy, setBusy] = useState(false);
  const [dismissed, setDismissed] = useState(() => sessionDismissed());
  const [error, setError] = useState<string | null>(null);

  // Nothing to do if the browser can't do WebAuthn, the user already has a
  // passkey, or they dismissed the prompt this session.
  if (dismissed || !props.user || props.user.hasPasskey || !props.client.isPasskeySupported()) {
    return null;
  }

  async function add() {
    setBusy(true);
    setError(null);
    try {
      await props.client.registerPasskey(navigatorLabel());
      setDismissed(true);
      rememberDismissed();
      props.onAdded?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't add a passkey.");
    } finally {
      setBusy(false);
    }
  }

  function dismiss() {
    setDismissed(true);
    rememberDismissed();
  }

  return (
    <div style={S.bar} role="region" aria-label="Add a passkey">
      <span style={S.icon} aria-hidden="true">🔑</span>
      <div style={S.text}>
        <strong>Make sign-in phishing-proof.</strong> Add a passkey and no fake
        site can ever trick you into handing over a code.
        {error && <div style={S.error}>{error}</div>}
      </div>
      <button style={{ ...S.add, background: accent }} onClick={add} disabled={busy}>
        {busy ? "Adding…" : "Add a passkey"}
      </button>
      <button style={S.dismiss} onClick={dismiss} aria-label="Not now">×</button>
    </div>
  );
}

const DISMISS_KEY = "pa_passkey_nudge_dismissed";
function sessionDismissed(): boolean {
  try {
    return sessionStorage.getItem(DISMISS_KEY) === "1";
  } catch {
    return false;
  }
}
function rememberDismissed() {
  try {
    sessionStorage.setItem(DISMISS_KEY, "1");
  } catch {
    /* ignore */
  }
}
function navigatorLabel(): string {
  if (typeof navigator === "undefined") return "This device";
  const ua = navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return "iPhone/iPad";
  if (/Android/.test(ua)) return "Android";
  if (/Mac/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows";
  return "This device";
}

const S: Record<string, CSSProperties> = {
  bar: { display: "flex", alignItems: "center", gap: 12, padding: "12px 16px", background: "#f8fafc", border: "1px solid #e2e8f0", borderRadius: 12, fontFamily: "system-ui,-apple-system,sans-serif", fontSize: 14, color: "#0f172a", maxWidth: 640 },
  icon: { fontSize: 20, flexShrink: 0 },
  text: { flex: 1, lineHeight: 1.4 },
  add: { color: "#fff", border: "none", borderRadius: 8, padding: "8px 14px", fontSize: 14, fontWeight: 600, cursor: "pointer", flexShrink: 0 },
  dismiss: { background: "transparent", border: "none", fontSize: 22, lineHeight: 1, color: "#94a3b8", cursor: "pointer", padding: "0 4px", flexShrink: 0 },
  error: { color: "#dc2626", fontSize: 13, marginTop: 4 },
};
