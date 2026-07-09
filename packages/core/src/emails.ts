// SPDX-License-Identifier: AGPL-3.0-or-later
import type { EmailMessage } from "./types.js";

// Plain, dependency-free transactional email templates. Deliberately minimal and
// inline-styled so they render everywhere and carry no tracking. Consumers can
// override by wrapping the EmailAdapter.

const wrap = (rpName: string, body: string): string => `
<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:440px;margin:0 auto;padding:32px 24px;color:#0f172a">
  <div style="font-size:20px;font-weight:800;letter-spacing:-.02em;margin-bottom:24px">${escapeHtml(rpName)}</div>
  ${body}
  <div style="margin-top:28px;color:#94a3b8;font-size:12px;line-height:1.5">
    If you didn't request this, you can safely ignore this email. Nobody can access your account without it.
  </div>
</div>`;

export function magicLinkEmail(rpName: string, url: string): Pick<EmailMessage, "subject" | "html" | "text"> {
  const body = `
    <p style="font-size:15px;line-height:1.5;margin:0 0 20px">Click the button below to sign in. This link expires shortly and can be used once.</p>
    <a href="${escapeAttr(url)}" style="display:inline-block;background:#0f172a;color:#fff;text-decoration:none;padding:12px 20px;border-radius:10px;font-weight:600;font-size:15px">Sign in</a>
    <p style="font-size:12px;color:#64748b;margin:20px 0 0;word-break:break-all">Or paste this URL: ${escapeHtml(url)}</p>`;
  return {
    subject: `Sign in to ${rpName}`,
    html: wrap(rpName, body),
    text: `Sign in to ${rpName}\n\nOpen this link to sign in (expires shortly, single use):\n${url}\n`,
  };
}

export function otpEmail(rpName: string, code: string): Pick<EmailMessage, "subject" | "html" | "text"> {
  const spaced = code.split("").join(" ");
  const body = `
    <p style="font-size:15px;line-height:1.5;margin:0 0 16px">Enter this code to finish signing in:</p>
    <div style="font-size:30px;font-weight:800;letter-spacing:.15em;background:#f1f5f9;border-radius:12px;padding:16px 0;text-align:center">${escapeHtml(spaced)}</div>`;
  return {
    subject: `Your ${rpName} verification code: ${code}`,
    html: wrap(rpName, body),
    text: `Your ${rpName} verification code is ${code}\nIt expires shortly.\n`,
  };
}

export function newDeviceEmail(
  rpName: string,
  info: { ip?: string | null; userAgent?: string | null; when: string },
): Pick<EmailMessage, "subject" | "html" | "text"> {
  const rows = [
    ["When", info.when],
    ["IP address", info.ip || "unknown"],
    ["Device", info.userAgent || "unknown"],
  ]
    .map(
      ([k, v]) =>
        `<tr><td style="color:#64748b;font-size:13px;padding:4px 12px 4px 0">${escapeHtml(k!)}</td><td style="font-size:13px">${escapeHtml(v!)}</td></tr>`,
    )
    .join("");
  const body = `
    <p style="font-size:15px;line-height:1.5;margin:0 0 16px">We noticed a sign-in to your ${escapeHtml(rpName)} account from a device we haven't seen before.</p>
    <table style="border-collapse:collapse;margin:0 0 16px">${rows}</table>
    <p style="font-size:14px;line-height:1.5;margin:0">If this was you, no action is needed. If it wasn't, sign out everywhere and review your passkeys from your account settings.</p>`;
  return {
    subject: `New sign-in to your ${rpName} account`,
    html: wrap(rpName, body),
    text: `New sign-in to your ${rpName} account\n\nWhen: ${info.when}\nIP: ${info.ip || "unknown"}\nDevice: ${info.userAgent || "unknown"}\n\nIf this wasn't you, sign out everywhere and review your passkeys.\n`,
  };
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}
function escapeAttr(s: string): string {
  return escapeHtml(s);
}