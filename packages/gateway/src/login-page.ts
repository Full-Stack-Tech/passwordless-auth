// SPDX-License-Identifier: AGPL-3.0-or-later
// Server-rendered login page for the gateway. Passkey + magic-link + OTP. The
// interactive logic lives in the bundled /_pa/login.js (built from
// src/client/login.ts) so @simplewebauthn/browser is only shipped to the page.

export function renderLoginPage(opts: { appName: string; accent: string; basePath: string; returnDomain: string }): string {
  const cfg = JSON.stringify({ basePath: opts.basePath, returnDomain: opts.returnDomain });
  return `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(opts.appName)} — Sign in</title>
<style>
  body{font-family:system-ui,sans-serif;background:linear-gradient(160deg,#0f172a,#1e293b);min-height:100vh;display:flex;align-items:center;justify-content:center;margin:0;padding:1.5rem}
  .card{background:#fff;color:#0f172a;width:360px;max-width:100%;border-radius:16px;padding:2.25rem 2rem;box-shadow:0 20px 50px rgba(0,0,0,.35);box-sizing:border-box}
  h1{font-size:22px;margin:0 0 4px}p.sub{color:#64748b;font-size:13px;margin:0 0 18px}
  input{width:100%;padding:11px 12px;border:1px solid #e2e8f0;border-radius:10px;font-size:15px;box-sizing:border-box;margin:6px 0}
  button{width:100%;padding:11px 12px;border-radius:10px;border:1px solid transparent;font-size:15px;font-weight:600;cursor:pointer;margin:6px 0}
  .primary{background:${opts.accent};color:#fff}.ghost{background:#fff;color:#0f172a;border:1px solid #e2e8f0}
  .or{text-align:center;color:#94a3b8;font-size:12px;text-transform:uppercase;letter-spacing:.08em;margin:12px 0}
  #status{font-size:13px;min-height:18px;margin-top:10px;text-align:center}.fine{margin-top:16px;color:#94a3b8;font-size:12px;text-align:center}
</style></head><body>
<div class="card">
  <h1>${escapeHtml(opts.appName)}</h1>
  <p class="sub">Sign in to continue — passwordless & secure.</p>
  <div id="passkeyWrap"><button id="passkeyBtn" class="primary">🔑 Sign in with a passkey</button><div class="or">or</div></div>
  <input id="email" type="email" placeholder="you@example.com" autocomplete="email webauthn">
  <button id="linkBtn" class="ghost">Email me a sign-in link</button>
  <div id="otpRow" style="display:none">
    <input id="otp" inputmode="numeric" placeholder="6-digit code" autocomplete="one-time-code">
    <button id="otpBtn" class="primary">Verify code</button>
  </div>
  <div id="status"></div>
  <p class="fine">No password to phish or leak.</p>
</div>
<script>window.__PA=${cfg}</script>
<script type="module" src="/_pa/login.js"></script>
</body></html>`;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}