// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useMemo, useState } from "react";
import { createClient, type PasswordlessClient, type PublicUser } from "./client.js";

export type AuthStatus = "loading" | "authenticated" | "unauthenticated" | "mfaPending";

export interface UseAuth {
  status: AuthStatus;
  user: PublicUser | null;
  /** Second-factor method owed, when status === "mfaPending". */
  method?: "otp" | "totp" | "off";
  /** ?auth= hint from the magic-link redirect (ok | otp | totp | denied | error). */
  redirectHint: string | null;
  client: PasswordlessClient;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}

// Session state + a memoized client. Re-checks the server on mount, so a
// magic-link redirect that lands back on the app resolves to the right state.
export function useAuth(opts: { basePath?: string } = {}): UseAuth {
  const client = useMemo(() => createClient(opts), [opts.basePath]);
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUser] = useState<PublicUser | null>(null);
  const [method, setMethod] = useState<UseAuth["method"]>(undefined);

  const redirectHint = useMemo(() => {
    if (typeof window === "undefined") return null;
    return new URLSearchParams(window.location.search).get("auth");
  }, []);

  const refresh = useCallback(async () => {
    try {
      const s = await client.getSession();
      if (s.authenticated) {
        setUser(s.user);
        setStatus("authenticated");
      } else if (s.mfaPending) {
        setMethod(s.method);
        setStatus("mfaPending");
      } else {
        setUser(null);
        setStatus("unauthenticated");
      }
    } catch {
      setStatus("unauthenticated");
    }
  }, [client]);

  const logout = useCallback(async () => {
    await client.logout();
    setUser(null);
    setStatus("unauthenticated");
  }, [client]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { status, user, method, redirectHint, client, refresh, logout };
}