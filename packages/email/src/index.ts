// SPDX-License-Identifier: AGPL-3.0-or-later
// Email adapters, in the user's stated priority order:
// Cloudflare Email (default) -> Resend -> Mailgun.
// SMTP (nodemailer, Node-only) is intentionally deferred to its own package so
// it never gets pulled into an edge bundle.

export { cloudflareEmail, cloudflareEmailRest } from "./cloudflare.js";
export { resendEmail } from "./resend.js";
export { mailgunEmail } from "./mailgun.js";
export { EmailSendError, parseFrom } from "./util.js";