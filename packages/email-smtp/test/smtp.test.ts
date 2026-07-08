import { describe, expect, test } from "bun:test";
import { smtpEmail, type Transporter } from "../src/index.js";

describe("smtpEmail", () => {
  test("maps EmailMessage onto the transporter, honoring per-message from", async () => {
    const sent: any[] = [];
    const transporter: Transporter = {
      async sendMail(mail) {
        sent.push(mail);
        return {};
      },
    };
    const adapter = smtpEmail({ from: "Default <auth@example.com>", transporter });

    await adapter.send({ to: "a@example.com", subject: "Hi", html: "<b>hi</b>", text: "hi" });
    await adapter.send({ to: "b@example.com", subject: "Yo", html: "<b>yo</b>", text: "yo", from: "Override <o@example.com>" });

    expect(sent[0]).toMatchObject({ from: "Default <auth@example.com>", to: "a@example.com", subject: "Hi" });
    expect(sent[1].from).toBe("Override <o@example.com>");
  });
});
