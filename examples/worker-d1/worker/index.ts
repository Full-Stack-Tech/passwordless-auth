import { createAuth, type EmailAdapter, type EmailMessage } from "@fullstacktechnyc/passwordless-core";
import { createSqlStorage, d1Driver, type SqlStorage } from "@fullstacktechnyc/passwordless-storage-sql";

interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  APP_ORIGIN: string;
  RP_ID: string;
  AUTH_SECRET: string;
}

// --- dev-only email capture -------------------------------------------------
// Instead of really sending, we stash the last email in memory and expose it at
// GET /dev/last-email, so the flow can be driven/inspected without a mailbox.
// (A production Worker would use `cloudflareEmail(env.EMAIL)` instead.)
let lastEmail: EmailMessage | null = null;
const captureEmail: EmailAdapter = {
  async send(message) {
    lastEmail = message;
    console.log(`\n📧 ${message.to} — ${message.subject}\n${message.text}\n`);
  },
};

let migrated: Promise<void> | null = null;
function ensureMigrated(storage: SqlStorage): Promise<void> {
  return (migrated ??= storage.migrate());
}

function buildAuth(env: Env) {
  const storage = createSqlStorage(d1Driver(env.DB));
  const auth = createAuth({
    storage,
    email: captureEmail,
    secret: env.AUTH_SECRET,
    rpID: env.RP_ID,
    rpName: "Passwordless Example",
    origin: env.APP_ORIGIN,
    magicLink: { from: "Example <auth@example.com>" },
    secondFactor: "otp",
    // Local dev is http://localhost — allow non-secure cookies so the session
    // cookie is actually stored. In production this stays true (https).
    cookie: { secure: env.APP_ORIGIN.startsWith("https") },
  });
  return { auth, storage };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const { auth, storage } = buildAuth(env);
    await ensureMigrated(storage);

    const url = new URL(request.url);
    if (url.pathname === "/dev/last-email") {
      return Response.json(lastEmail ?? { none: true });
    }

    const res = await auth.handler(request);
    if (res) return res;

    // Not an auth route — serve the static demo page.
    return env.ASSETS.fetch(request);
  },
};
