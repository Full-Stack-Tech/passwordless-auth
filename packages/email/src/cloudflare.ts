// SPDX-License-Identifier: AGPL-3.0-or-later
import type { EmailAdapter, EmailMessage } from "@fullstacktechnyc/passwordless-core";
import { EmailSendError, parseFrom } from "./util.js";

// Cloudflare Email — two flavors.
//
// 1. Workers binding (recommended inside a Worker): no API keys. Requires the
//    `send_email` binding in wrangler.jsonc and the sending domain onboarded via
//    `wrangler email sending enable <domain>`.
// 2. REST API (for Node / homelab / anything off-Workers): Bearer token.

interface SendEmailBinding {
  send(message: {
    to: string;
    from: { email: string; name?: string };
    subject: string;
    html: string;
    text: string;
  }): Promise<unknown>;
}

/** Cloudflare Email via the Workers `send_email` binding. `from` defaults the
 *  sender when a message doesn't carry one. */
export function cloudflareEmail(binding: SendEmailBinding, opts: { from?: string } = {}): EmailAdapter {
  return {
    async send(message: EmailMessage) {
      const from = parseFrom(message.from ?? opts.from ?? "");
      if (!from.email) throw new EmailSendError("cloudflare", 0, "no `from` address configured");
      await binding.send({
        to: message.to,
        from,
        subject: message.subject,
        html: message.html,
        text: message.text,
      });
    },
  };
}

/** Cloudflare Email via the REST API (off-Workers). Note the REST payload uses
 *  `address` (not `email`) in the `from` object. */
export function cloudflareEmailRest(opts: {
  accountId: string;
  apiToken: string;
  from: string;
}): EmailAdapter {
  const endpoint = `https://api.cloudflare.com/client/v4/accounts/${opts.accountId}/email/sending/send`;
  return {
    async send(message: EmailMessage) {
      const from = parseFrom(message.from ?? opts.from);
      const res = await fetch(endpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${opts.apiToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          to: message.to,
          from: { address: from.email, name: from.name },
          subject: message.subject,
          html: message.html,
          text: message.text,
        }),
      });
      if (!res.ok) throw new EmailSendError("cloudflare-rest", res.status, await safeText(res));
    },
  };
}

async function safeText(res: Response): Promise<string> {
  try {
    return (await res.text()).slice(0, 500);
  } catch {
    return "";
  }
}