import { DatabaseSync } from "node:sqlite";
import { createGateway, defaultLoginScript, serve } from "@fullstacktechnyc/passwordless-gateway";
import { createSqlStorage, sqliteDriver } from "@fullstacktechnyc/passwordless-storage-sql";
import { resendEmail } from "@fullstacktechnyc/passwordless-email";

// A self-hosted passwordless SSO gateway for a homelab. Put it behind Caddy's
// `forward_auth` (see Caddyfile) and every protected service requires a passkey
// or magic link — with zero code in the services themselves.
//
// Sovereign stack end to end: node:sqlite for storage, WebCrypto for the auth,
// jose for the forwarded identity token. No external database, no hosted auth.

const {
  PORT = "9099",
  AUTH_ORIGIN = "https://auth.lab.example.com",
  COOKIE_DOMAIN = ".lab.example.com",
  RP_ID = "lab.example.com",
  AUTH_SECRET,
  ALLOWED_EMAILS = "",
  RESEND_API_KEY,
  MAIL_FROM = "auth@lab.example.com",
} = process.env;

if (!AUTH_SECRET) throw new Error("Set AUTH_SECRET (32+ random chars).");

const storage = createSqlStorage(sqliteDriver(new DatabaseSync(process.env.DB_PATH ?? "./gateway.db")));
await storage.migrate();

const gateway = createGateway({
  storage,
  email: resendEmail({ apiKey: RESEND_API_KEY ?? "", from: MAIL_FROM }),
  secret: AUTH_SECRET,
  rpID: RP_ID,
  rpName: "Homelab",
  origin: AUTH_ORIGIN,
  cookieDomain: COOKIE_DOMAIN,
  // Only these accounts may pass. Comma-separated emails and/or "@domain".
  allowedEmails: ALLOWED_EMAILS.split(",").map((s) => s.trim()).filter(Boolean),
  magicLink: { from: MAIL_FROM },
  // Forward a signed identity JWT to backends that want it.
  jwt: { ttlSeconds: 300 },
  loginScript: defaultLoginScript,
});

serve(gateway, { port: Number(PORT), host: "0.0.0.0" });
