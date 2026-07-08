import { createClient } from "@fullstacktechnyc/passwordless-react/client";

// Vanilla demo driver — no framework, to keep the example about the auth flow.
// Reuses the SAME client the React components use.
const client = createClient({ basePath: "/api/auth" });

const $ = (id: string) => document.getElementById(id)!;
const show = (id: string, on: boolean) => ($(id).style.display = on ? "" : "none");
const setStatus = (msg: string, err = false) => {
  const el = $("status");
  el.textContent = msg;
  el.style.color = err ? "#dc2626" : "#16a34a";
};

async function render() {
  const s = await client.getSession();
  if (s.authenticated) {
    show("signedOut", false);
    show("signedIn", true);
    $("who").textContent = s.user.email;
    // Only nudge the user to add a passkey if they don't already have one.
    show("addPasskeyBtn", !s.user.hasPasskey);
  } else {
    show("signedOut", true);
    show("signedIn", false);
    show("otpRow", !!s.mfaPending);
  }
}

$("passkeyBtn").addEventListener("click", async () => {
  try {
    await client.loginWithPasskey();
    setStatus("Signed in with passkey.");
    await render();
  } catch (e) {
    setStatus((e as Error).message, true);
  }
});

$("linkBtn").addEventListener("click", async () => {
  const email = ($("email") as HTMLInputElement).value;
  try {
    await client.sendMagicLink(email);
    setStatus("Magic link sent — check your email (or the dev console).");
  } catch (e) {
    setStatus((e as Error).message, true);
  }
});

$("otpBtn").addEventListener("click", async () => {
  const code = ($("otp") as HTMLInputElement).value;
  try {
    await client.verifyOtp(code);
    setStatus("Verified.");
    await render();
  } catch (e) {
    setStatus((e as Error).message, true);
  }
});

$("addPasskeyBtn").addEventListener("click", async () => {
  try {
    await client.registerPasskey("Demo device");
    setStatus("Passkey registered — try logging out and back in with it.");
  } catch (e) {
    setStatus((e as Error).message, true);
  }
});

$("logoutBtn").addEventListener("click", async () => {
  await client.logout();
  setStatus("Signed out.");
  await render();
});

void render();
