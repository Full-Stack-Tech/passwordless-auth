// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CSSProperties } from "react";
import type { PasswordlessClient } from "./client.js";

export interface OAuthButtonsProps {
  client: PasswordlessClient;
  /** Which providers to show. Default `["google", "github"]`. */
  providers?: Array<"google" | "github">;
  /** Same-origin path to return to after signing in. */
  returnTo?: string;
  /** Optional label prefix (default "Continue with"). */
  label?: string;
}

// Branded, dependency-free "Continue with …" buttons. Logos are inline SVG (no
// external assets), so they work in any CSP. Requires the OAuth plugin mounted
// server-side; clicking redirects to the provider.
export function OAuthButtons(props: OAuthButtonsProps) {
  const providers = props.providers ?? ["google", "github"];
  const label = props.label ?? "Continue with";
  return (
    <div style={S.wrap}>
      {providers.map((p) =>
        p === "google" ? (
          <button key="google" type="button" style={{ ...S.btn, ...S.google }} onClick={() => props.client.startOAuth("google", { returnTo: props.returnTo })}>
            <GoogleMark /> {label} Google
          </button>
        ) : (
          <button key="github" type="button" style={{ ...S.btn, ...S.github }} onClick={() => props.client.startOAuth("github", { returnTo: props.returnTo })}>
            <GitHubMark /> {label} GitHub
          </button>
        ),
      )}
    </div>
  );
}

function GoogleMark() {
  return (
    <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" style={S.icon}>
      <path fill="#4285F4" d="M17.64 9.2c0-.64-.06-1.25-.16-1.84H9v3.48h4.84a4.14 4.14 0 0 1-1.8 2.72v2.26h2.92c1.7-1.57 2.68-3.88 2.68-6.62z" />
      <path fill="#34A853" d="M9 18c2.43 0 4.47-.8 5.96-2.18l-2.92-2.26c-.8.54-1.84.86-3.04.86-2.34 0-4.32-1.58-5.03-3.7H.96v2.33A9 9 0 0 0 9 18z" />
      <path fill="#FBBC05" d="M3.97 10.72a5.4 5.4 0 0 1 0-3.44V4.95H.96a9 9 0 0 0 0 8.1l3.01-2.33z" />
      <path fill="#EA4335" d="M9 3.58c1.32 0 2.5.45 3.44 1.35l2.58-2.58C13.46.9 11.43 0 9 0A9 9 0 0 0 .96 4.95l3.01 2.33C4.68 5.16 6.66 3.58 9 3.58z" />
    </svg>
  );
}

function GitHubMark() {
  return (
    <svg width="18" height="18" viewBox="0 0 16 16" fill="#fff" aria-hidden="true" style={S.icon}>
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
}

const S: Record<string, CSSProperties> = {
  wrap: { display: "flex", flexDirection: "column", gap: 10 },
  btn: {
    display: "inline-flex",
    alignItems: "center",
    justifyContent: "center",
    gap: 10,
    width: "100%",
    padding: ".7rem 1rem",
    borderRadius: 10,
    fontSize: 15,
    fontWeight: 600,
    cursor: "pointer",
    boxSizing: "border-box",
  },
  google: { background: "#fff", color: "#1f2937", border: "1px solid #e2e8f0" },
  github: { background: "#24292f", color: "#fff", border: "1px solid #24292f" },
  icon: { flex: "0 0 auto" },
};
