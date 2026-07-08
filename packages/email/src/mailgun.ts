// SPDX-License-Identifier: AGPL-3.0-or-later
import type { EmailAdapter, EmailMessage } from "@fullstacktechnyc/passwordless-core";
import { EmailSendError } from "./util.js";

// Mailgun via its REST API (form-encoded). `region: "eu"` targets api.eu.mailgun.net.
export function mailgunEmail(opts: {
  apiKey: string;
  domain: string;
  from: string;
  region?: "us" | "eu";
}): EmailAdapter {
  const host = opts.region === "eu" ? "api.eu.mailgun.net" : "api.mailgun.net";
  const endpoint = `https://${host}/v3/${opts.domain}/messages`;
  return {
    async send(message: EmailMessage) {
      const form = new URLSearchParams({
        from: message.from ?? opts.from,
        to: message.to,
        subject: message.subject,
        html: message.html,
        text: message.text,
      });
      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          // Mailgun uses HTTP Basic auth: username "api", password = API key.
          authorization: `Basic ${btoa(`api:${opts.apiKey}`)}`,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: form.toString(),
      });
      if (!res.ok) throw new EmailSendError("mailgun", res.status, (await res.text()).slice(0, 500));
    },
  };
}