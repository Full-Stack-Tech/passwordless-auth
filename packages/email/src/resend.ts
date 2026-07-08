// SPDX-License-Identifier: AGPL-3.0-or-later
import type { EmailAdapter, EmailMessage } from "@fullstacktechnyc/passwordless-core";
import { EmailSendError } from "./util.js";

// Resend (https://resend.com) via its REST API. Fetch-based, edge-safe.
export function resendEmail(opts: { apiKey: string; from: string }): EmailAdapter {
  return {
    async send(message: EmailMessage) {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          authorization: `Bearer ${opts.apiKey}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          from: message.from ?? opts.from,
          to: message.to,
          subject: message.subject,
          html: message.html,
          text: message.text,
        }),
      });
      if (!res.ok) {
        throw new EmailSendError("resend", res.status, (await res.text()).slice(0, 500));
      }
    },
  };
}