// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ReactNode } from "react";
import { PasswordlessLogin } from "./PasswordlessLogin.js";
import { useAuth } from "./useAuth.js";

export interface AuthGateProps {
  children: ReactNode;
  basePath?: string;
  appName?: string;
  tagline?: ReactNode;
  logo?: ReactNode;
  accent?: string;
  /** Custom loading node while the session resolves. */
  loading?: ReactNode;
}

// Drop-in gate: renders `children` only when fully authenticated, otherwise the
// passwordless login card. This is the one-liner replacement for a hand-rolled
// AuthGate (e.g. Archeon's Google-only version).
export function AuthGate(props: AuthGateProps) {
  const auth = useAuth({ basePath: props.basePath });

  if (auth.status === "loading") {
    return <>{props.loading ?? <DefaultLoading />}</>;
  }

  if (auth.status === "authenticated") {
    return <>{props.children}</>;
  }

  return (
    <PasswordlessLogin
      client={auth.client}
      appName={props.appName}
      tagline={props.tagline}
      logo={props.logo}
      accent={props.accent}
      startOnOtp={auth.status === "mfaPending"}
      mfaMethod={auth.method}
      denied={auth.redirectHint === "denied"}
      onAuthenticated={() => void auth.refresh()}
    />
  );
}

function DefaultLoading() {
  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#0f172a" }}>
      <div
        style={{
          width: 34,
          height: 34,
          borderRadius: "50%",
          border: "3px solid rgba(255,255,255,.25)",
          borderTopColor: "#fff",
          animation: "pa-spin .8s linear infinite",
        }}
      />
      <style>{"@keyframes pa-spin{to{transform:rotate(360deg)}}"}</style>
    </div>
  );
}