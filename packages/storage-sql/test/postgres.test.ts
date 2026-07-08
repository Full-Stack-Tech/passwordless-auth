import { describe, expect, test } from "bun:test";
import { SQL } from "bun";
import { createAuth } from "@fullstacktechnyc/passwordless-core";
import { CaptureEmail } from "@fullstacktechnyc/passwordless-core/testing";
import { createSqlStorage, pgDriver } from "../src/index.js";

// Real-Postgres integration for pgDriver, gated on PG_TEST_URL so it skips when
// no database is available. Uses Bun's built-in bun:sql client, adapted to the
// structural { query(text, values) } shape pgDriver expects.

const PG = process.env.PG_TEST_URL;
const BASE = "https://app.example.com";

(PG ? describe : describe.skip)("Postgres storage — full flow", () => {
  test("magic link + OTP persists to Postgres and authenticates", async () => {
    const sql = new SQL(PG!);
    const client = {
      query: async (text: string, values?: unknown[]) => ({
        rows: (await sql.unsafe(text, values ?? [])) as Record<string, unknown>[],
      }),
    };
    const storage = createSqlStorage(pgDriver(client));
    // clean slate
    await sql.unsafe(
      "DROP TABLE IF EXISTS pa_users, pa_credentials, pa_sessions, pa_verifications, pa_totp, pa_rate_limits CASCADE;",
    );
    await storage.migrate();

    const email = new CaptureEmail();
    const auth = createAuth({
      storage,
      email,
      secret: "pg-secret-of-sufficient-length-123456",
      rpID: "example.com",
      rpName: "Example",
      origin: BASE,
      magicLink: { from: "auth@example.com" },
    });

    const req = (path: string, init: RequestInit & { cookie?: string } = {}) => {
      const headers = new Headers(init.headers);
      headers.set("content-type", "application/json");
      if (init.cookie) headers.set("cookie", init.cookie);
      return new Request(BASE + path, { ...init, headers });
    };
    const jarFrom = (res: Response, prev = "") => {
      const store: Record<string, string> = {};
      for (const p of prev.split("; ").filter(Boolean)) {
        const i = p.indexOf("=");
        store[p.slice(0, i)] = p.slice(i + 1);
      }
      for (const sc of res.headers.getSetCookie()) {
        const [pair] = sc.split(";");
        const i = pair!.indexOf("=");
        const k = pair!.slice(0, i);
        const v = pair!.slice(i + 1);
        if (v === "") delete store[k];
        else store[k] = v;
      }
      return Object.entries(store).map(([k, v]) => `${k}=${v}`).join("; ");
    };

    await auth.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: "pg@example.com" }) }));
    const link = /(https:\/\/\S+verify\S+)/.exec(email.last!.text)![1]!;
    const u = new URL(link);
    const verify = await auth.handler(req(u.pathname + u.search));
    let cookie = jarFrom(verify!);

    const code = /(\d{6})/.exec(email.last!.text)![1]!;
    const otp = await auth.handler(req("/api/auth/otp/verify", { method: "POST", cookie, body: JSON.stringify({ code }) }));
    expect(otp!.status).toBe(200);
    cookie = jarFrom(otp!, cookie);

    const me = await auth.handler(req("/api/auth/session", { cookie }));
    expect(await me!.json()).toMatchObject({ authenticated: true, user: { email: "pg@example.com" } });

    // Confirm the row landed in Postgres with a correct BIGINT timestamp.
    const stored = await storage.getUserByEmail("pg@example.com");
    expect(stored?.emailVerified).toBe(true);
    expect(typeof stored?.createdAt).toBe("number");
    expect(stored!.createdAt).toBeGreaterThan(1_000_000_000_000);

    await sql.end();
  });
});
