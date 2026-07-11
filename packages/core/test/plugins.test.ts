// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, test } from "bun:test";
import { createAuth } from "../src/auth.js";
import { CaptureEmail, MemoryStorage } from "../src/testing.js";
import type { AuthPlugin } from "../src/types.js";

const BASE = "https://app.example.com";

// A toy "provider" that trusts whoever's named in ?email=, to exercise the
// plugin seam (route params + completeLogin) without any real OAuth.
function testProvider(): AuthPlugin {
  return {
    name: "test",
    routes: [
      {
        method: "GET",
        path: "/ext/:provider/callback",
        handler: async ({ params, url, request, plugin }) =>
          plugin.completeLogin({
            email: url.searchParams.get("email") ?? "",
            request,
            method: `oauth:${params.provider}`,
            lastMethod: "google",
            oauth: { provider: params.provider!, providerAccountId: "acct-123" },
          }),
      },
    ],
  };
}

function makeAuth(overrides = {}) {
  const storage = new MemoryStorage();
  const email = new CaptureEmail();
  const auth = createAuth({
    storage,
    email,
    secret: "plugin-secret-of-good-length-123456",
    rpID: "example.com",
    rpName: "Example",
    origin: BASE,
    magicLink: { from: "auth@example.com" },
    allowedEmails: ["allowed@example.com"],
    plugins: [testProvider()],
    ...overrides,
  });
  return { auth, storage, email };
}

function req(path: string, init: RequestInit & { cookie?: string } = {}) {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("cookie", init.cookie);
  return new Request(BASE + path, { ...init, headers });
}

function jar() {
  const store: Record<string, string> = {};
  return {
    absorb(res: Response) {
      for (const sc of res.headers.getSetCookie()) {
        const [pair] = sc.split(";");
        const i = pair!.indexOf("=");
        const k = pair!.slice(0, i);
        const v = pair!.slice(i + 1);
        if (v === "") delete store[k!];
        else store[k!] = v;
      }
    },
    header() {
      return Object.entries(store).map(([k, v]) => `${k}=${v}`).join("; ");
    },
  };
}

describe("plugin seam", () => {
  test("a :param plugin route completes a login through completeLogin", async () => {
    const { auth } = makeAuth();
    const res = await auth.handler(req("/api/auth/ext/google/callback?email=allowed@example.com"));
    expect(res!.status).toBe(302);
    expect(res!.headers.get("location")).toContain("auth=ok");

    const c = jar();
    c.absorb(res!);
    const me = await auth.handler(req("/api/auth/session", { cookie: c.header() }));
    expect(await me!.json()).toMatchObject({ authenticated: true, user: { email: "allowed@example.com" } });
  });

  test("completeLogin enforces the allow-list", async () => {
    const { auth } = makeAuth();
    const res = await auth.handler(req("/api/auth/ext/google/callback?email=stranger@evil.com"));
    expect(res!.status).toBe(302);
    expect(res!.headers.get("location")).toContain("auth=denied");
  });

  test("plugin login sets the last-method hint and records a login event", async () => {
    const { auth, storage } = makeAuth();
    const res = await auth.handler(req("/api/auth/ext/google/callback?email=allowed@example.com"));
    const hint = res!.headers.getSetCookie().find((s) => s.startsWith("pl_last_method="));
    expect(hint).toContain("pl_last_method=google");

    const user = (await storage.getUserByEmail("allowed@example.com"))!;
    const events = await storage.listAuthEvents(user.id);
    expect(events.some((e) => e.type === "login" && e.detail?.method === "oauth:google")).toBe(true);
  });

  test("unmatched routes still 404 (plugins never shadow the miss)", async () => {
    const { auth } = makeAuth();
    const res = await auth.handler(req("/api/auth/ext/google")); // wrong arity
    expect(res!.status).toBe(404);
  });
});
