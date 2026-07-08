// SPDX-License-Identifier: AGPL-3.0-or-later
import nodemailer from "nodemailer";
import type { EmailAdapter, EmailMessage } from "@fullstacktechnyc/passwordless-core";

// SMTP email adapter (nodemailer). For self-hosted mail servers or any SMTP
// relay. Node-only. Kept in its own package so nodemailer never gets bundled
// into a Workers/edge build.

/** Minimal transporter shape — lets you inject a custom/mock transport (or a
 *  pre-built nodemailer transporter) instead of connection details. */
export interface Transporter {
  sendMail(mail: {
    from?: string;
    to: string;
    subject: string;
    html: string;
    text: string;
  }): Promise<unknown>;
}

export interface SmtpOptions {
  /** Default sender, e.g. "Example <auth@example.com>". */
  from: string;
  /** A ready-made transporter (or mock). Takes precedence over connection opts. */
  transporter?: Transporter;
  /** Connection URL, e.g. "smtps://user:pass@smtp.example.com:465". */
  url?: string;
  host?: string;
  port?: number;
  /** true for 465 (implicit TLS); false for 587 (STARTTLS). */
  secure?: boolean;
  auth?: { user: string; pass: string };
}

export function smtpEmail(opts: SmtpOptions): EmailAdapter {
  const transporter: Transporter =
    opts.transporter ??
    nodemailer.createTransport(
      opts.url ?? { host: opts.host, port: opts.port, secure: opts.secure, auth: opts.auth },
    );

  return {
    async send(message: EmailMessage) {
      await transporter.sendMail({
        from: message.from ?? opts.from,
        to: message.to,
        subject: message.subject,
        html: message.html,
        text: message.text,
      });
    },
  };
}