// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useState, type CSSProperties } from "react";
import type { PasskeyInfo, PasswordlessClient } from "./client.js";

export interface PasskeyManagerProps {
  client: PasswordlessClient;
  accent?: string;
}

// Signed-in passkey management: list, add, rename, delete. Encourages a **backup**
// passkey (a second device) — the biggest lever against lockout, complementing
// account recovery codes.
export function PasskeyManager(props: PasskeyManagerProps) {
  const accent = props.accent ?? "#0f172a";
  const [passkeys, setPasskeys] = useState<PasskeyInfo[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    try {
      setPasskeys(await props.client.listPasskeys());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Couldn't load passkeys.");
    }
  }
  useEffect(() => {
    void refresh();
  }, []);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  if (!props.client.isPasskeySupported()) {
    return <p style={S.muted}>This browser doesn't support passkeys.</p>;
  }

  const count = passkeys?.length ?? 0;

  return (
    <div style={S.wrap}>
      <div style={S.head}>
        <strong>Passkeys</strong>
        <button style={{ ...S.add, background: accent }} disabled={busy} onClick={() => run(() => props.client.registerPasskey(defaultLabel()))}>
          + Add a passkey
        </button>
      </div>

      {count === 1 && (
        <div style={S.tip}>Add a <b>second</b> passkey on another device so a lost device can't lock you out.</div>
      )}
      {error && <div style={S.err}>{error}</div>}

      {passkeys === null ? (
        <p style={S.muted}>Loading…</p>
      ) : count === 0 ? (
        <p style={S.muted}>No passkeys yet — add one to sign in without email.</p>
      ) : (
        <ul style={S.list}>
          {passkeys.map((pk) => (
            <li key={pk.id} style={S.row}>
              <span style={S.key} aria-hidden="true">🔑</span>
              <span style={S.name}>{pk.deviceName || "Unnamed passkey"}</span>
              <span style={S.meta}>{pk.lastUsedAt ? "used" : "added"} {fmt(pk.lastUsedAt ?? pk.createdAt)}</span>
              <button
                style={S.link}
                disabled={busy}
                onClick={() => {
                  const name = prompt("Rename passkey", pk.deviceName ?? "");
                  if (name !== null) void run(() => props.client.renamePasskey(pk.id, name || null));
                }}
              >
                rename
              </button>
              <button style={{ ...S.link, color: "#dc2626" }} disabled={busy} onClick={() => run(() => props.client.deletePasskey(pk.id))}>
                remove
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function defaultLabel(): string {
  if (typeof navigator === "undefined") return "This device";
  const ua = navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return "iPhone/iPad";
  if (/Android/.test(ua)) return "Android";
  if (/Mac/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows";
  return "This device";
}
function fmt(ms: number): string {
  try {
    return new Date(ms).toLocaleDateString();
  } catch {
    return "";
  }
}

const S: Record<string, CSSProperties> = {
  wrap: { fontFamily: "system-ui,-apple-system,sans-serif", fontSize: 14, color: "#0f172a", maxWidth: 480 },
  head: { display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 },
  add: { color: "#fff", border: "none", borderRadius: 8, padding: "6px 12px", fontSize: 13, fontWeight: 600, cursor: "pointer" },
  tip: { background: "#eff6ff", border: "1px solid #bfdbfe", color: "#1e40af", borderRadius: 8, padding: "8px 10px", fontSize: 13, marginBottom: 10 },
  err: { background: "#fef2f2", border: "1px solid #fecaca", color: "#b91c1c", borderRadius: 8, padding: "8px 10px", fontSize: 13, marginBottom: 10 },
  list: { listStyle: "none", padding: 0, margin: 0, display: "flex", flexDirection: "column", gap: 6 },
  row: { display: "flex", alignItems: "center", gap: 8, padding: "8px 10px", border: "1px solid #e2e8f0", borderRadius: 8 },
  key: { fontSize: 16 },
  name: { fontWeight: 600 },
  meta: { color: "#94a3b8", fontSize: 12, marginLeft: "auto" },
  link: { background: "transparent", border: "none", color: "#64748b", cursor: "pointer", fontSize: 13, textDecoration: "underline", padding: 0 },
  muted: { color: "#94a3b8", fontSize: 13 },
};
