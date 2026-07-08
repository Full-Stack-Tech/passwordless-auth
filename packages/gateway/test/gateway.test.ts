import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { jwtVerify } from "jose";
import { CaptureEmail } from "@fullstacktechnyc/passwordless-core/testing";
import { createSqlStorage, sqliteDriver } from "@fullstacktechnyc/passwordless-storage-sql";
import { createGateway } from "../src/index.js";

const AUTH_ORIGIN = "https://auth.lab.test";
const SECRET = "gateway-secret-of-good-length-123456";

async function setup() {
  const storage = createSqlStorage(sqliteDriver(new Database(":memory:")));
  await storage.migrate();
  const email = new CaptureEmail();
  const gateway = createGateway({
    storage,
    email,
    secret: SECRET,
    rpID: "lab.test",
    rpName: "Homelab",
    origin: AUTH_ORIGIN,
    cookieDomain: ".lab.test",
    allowedEmails: ["@lab.test"],
    magicLink: { from: "auth@lab.test" },
    jwt: { ttlSeconds: 120 },
    loginScript: "/* login bundle */",
  });
  return { gateway, email };
}

function req(path: string, init: RequestInit & { cookie?: string } = {}) {
  const headers = new Headers(init.headers);
  headers.set("content-type", "application/json");
  if (init.cookie) headers.set("cookie", init.cookie);
  return new Request(AUTH_ORIGIN + path, { ...init, headers });
}

function cookiesFrom(res: Response, prev = ""): string {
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
}

async function login(gateway: Awaited<ReturnType<typeof setup>>["gateway"], email: CaptureEmail): Promise<string> {
  await gateway.handler(req("/api/auth/magic-link/start", { method: "POST", body: JSON.stringify({ email: "me@lab.test" }) }));
  const link = /(https:\/\/\S+verify\S+)/.exec(email.last!.text)![1]!;
  const u = new URL(link);
  const v = await gateway.handler(req(u.pathname + u.search));
  let cookie = cookiesFrom(v);
  const code = /(\d{6})/.exec(email.last!.text)![1]!;
  const otp = await gateway.handler(req("/api/auth/otp/verify", { method: "POST", cookie, body: JSON.stringify({ code }) }));
  return cookiesFrom(otp, cookie);
}

describe("forward-auth gateway", () => {
  test("unauthenticated /verify redirects to the login page with a return dest", async () => {
    const { gateway } = await setup();
    const res = await gateway.handler(
      req("/verify", { headers: { "x-forwarded-proto": "https", "x-forwarded-host": "grafana.lab.test", "x-forwarded-uri": "/dashboards" } }),
    );
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("location")!);
    expect(loc.origin + loc.pathname).toBe(AUTH_ORIGIN + "/");
    expect(loc.searchParams.get("rd")).toBe("https://grafana.lab.test/dashboards");
  });

  test("authenticated /verify returns 200 with identity headers + a valid JWT", async () => {
    const { gateway, email } = await setup();
    const cookie = await login(gateway, email);

    const res = await gateway.handler(
      req("/verify", { cookie, headers: { "x-forwarded-host": "grafana.lab.test", "x-forwarded-uri": "/" } }),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Remote-Email")).toBe("me@lab.test");
    expect(res.headers.get("Remote-User")).toBeTruthy();

    const token = res.headers.get("X-Auth-Token")!;
    const { payload } = await jwtVerify(token, new TextEncoder().encode(SECRET), { issuer: AUTH_ORIGIN });
    expect(payload.email).toBe("me@lab.test");
    expect(payload.sub).toBe(res.headers.get("Remote-User"));
  });

  test("serves the login page and the client bundle", async () => {
    const { gateway } = await setup();
    const page = await gateway.handler(req("/"));
    expect(page.headers.get("content-type")).toContain("text/html");
    expect(await page.text()).toContain("Sign in");

    const js = await gateway.handler(req("/_pa/login.js"));
    expect(js.headers.get("content-type")).toContain("javascript");
    expect(await js.text()).toContain("login bundle");
  });

  test("a logged-out session no longer passes /verify", async () => {
    const { gateway, email } = await setup();
    let cookie = await login(gateway, email);
    const out = await gateway.handler(req("/api/auth/logout", { method: "POST", cookie }));
    cookie = cookiesFrom(out, cookie);
    const res = await gateway.handler(req("/verify", { cookie, headers: { "x-forwarded-host": "grafana.lab.test" } }));
    expect(res.status).toBe(302);
  });
});
