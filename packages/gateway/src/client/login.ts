// SPDX-License-Identifier: AGPL-3.0-or-later
import { createClient } from "@fullstacktechnyc/passwordless-react/client";
import { isSafeReturnUrl } from "../safe-redirect.js";

// Browser logic for the gateway login page. Bundled to dist/login.js and served
// at /_pa/login.js. Handles the `rd` (return-destination) round-trip, including
// across the magic-link email hop via localStorage.

declare global {
  interface Window {
    __PA?: { basePath?: string; returnDomain?: string };
  }
}

const client = createClient({ basePath: window.__PA?.basePath ?? "/api/auth" });
const returnDomain = window.__PA?.returnDomain ?? "";
const $ = (id: string) => document.getElementById(id)!;
const params = new URLSearchParams(location.search);
const RD_KEY = "pa_rd";

// Persist the return destination so it survives the magic-link email hop — but
// ONLY if it's a same-site destination (open-redirect guard).
const rd = params.get("rd");
if (rd && isSafeReturnUrl(rd, returnDomain)) localStorage.setItem(RD_KEY, rd);
const returnTo = () => {
  const stored = localStorage.getItem(RD_KEY);
  return stored && isSafeReturnUrl(stored, returnDomain) ? stored : "/";
};

function setStatus(msg: string, err = false) {
  const el = $("status");
  el.textContent = msg;
  el.style.color = err ? "#dc2626" : "#16a34a";
}

function done() {
  const to = returnTo();
  localStorage.removeItem(RD_KEY);
  location.href = to;
}

async function init() {
  // Hide passkey button where WebAuthn isn't available.
  if (!client.isPasskeySupported()) $("passkeyWrap").style.display = "none";
  // If we came back from a magic link, we may already be mid-2FA.
  const s = await client.getSession();
  if (s.authenticated) return done();
  if (!s.authenticated && s.mfaPending) {
    $("otpRow").style.display = "";
    setStatus("Enter the code we emailed you.");
  }
}

$("passkeyBtn").addEventListener("click", () =>
  guard(async () => {
    await client.loginWithPasskey();
    done();
  }),
);

$("linkBtn").addEventListener("click", () =>
  guard(async () => {
    await client.sendMagicLink(($("email") as HTMLInputElement).value);
    setStatus("Check your email for a sign-in link.");
  }),
);

$("otpBtn").addEventListener("click", () =>
  guard(async () => {
    await client.verifyOtp(($("otp") as HTMLInputElement).value);
    done();
  }),
);

async function guard(fn: () => Promise<void>) {
  try {
    await fn();
  } catch (e) {
    setStatus(e instanceof Error ? e.message : "Something went wrong.", true);
  }
}

void init();