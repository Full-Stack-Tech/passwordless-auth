// SPDX-License-Identifier: AGPL-3.0-or-later
import { existsSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { SCHEMA } from "@fullstacktechnyc/passwordless-storage-sql";
import { authModule, nextSteps, type Email, type Recipe, type Storage, type Target } from "./templates.js";

// passwordless-auth — a tiny, dependency-light CLI to scaffold auth into a
// project, mint a signing secret, and print the SQL schema.

const HELP = `passwordless-auth — sovereign passwordless auth

Usage:
  passwordless-auth init [--target worker|node|astro] [--storage d1|sqlite|postgres]
                         [--email cloudflare|resend|smtp|mailgun] [--out <path>] [--force]
  passwordless-auth secret [--bytes 32]      Generate a signing secret (AUTH_SECRET)
  passwordless-auth schema                    Print the SQL schema (SQLite/D1/Postgres)
  passwordless-auth help

Defaults: --target worker --storage d1 --email cloudflare --out src/auth.ts
`;

function main(argv: string[]): number {
  const { positionals, values } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      target: { type: "string" },
      storage: { type: "string" },
      email: { type: "string" },
      out: { type: "string" },
      bytes: { type: "string" },
      force: { type: "boolean", default: false },
    },
  });

  const cmd = positionals[0] ?? "help";
  switch (cmd) {
    case "secret":
      console.log(generateSecret(Number(values.bytes ?? 32)));
      return 0;
    case "schema":
      console.log(SCHEMA.trim());
      return 0;
    case "init":
      return init(values);
    case "help":
    default:
      console.log(HELP);
      return cmd === "help" ? 0 : 1;
  }
}

function generateSecret(bytes: number): string {
  const buf = new Uint8Array(Math.max(16, bytes));
  crypto.getRandomValues(buf);
  let bin = "";
  for (const b of buf) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function init(values: Record<string, unknown>): number {
  const target = (values.target ?? "worker") as Target;
  const storage = (values.storage ?? (target === "worker" ? "d1" : "sqlite")) as Storage;
  const email = (values.email ?? (target === "worker" ? "cloudflare" : "resend")) as Email;
  const out = (values.out as string) ?? "src/auth.ts";

  if (!["worker", "node", "astro"].includes(target)) return fail(`unknown --target "${target}"`);
  if (!["d1", "sqlite", "postgres"].includes(storage)) return fail(`unknown --storage "${storage}"`);
  if (!["cloudflare", "resend", "smtp", "mailgun"].includes(email)) return fail(`unknown --email "${email}"`);
  if (target !== "worker" && storage === "d1") return fail(`--storage d1 requires --target worker`);
  if (target !== "worker" && email === "cloudflare") {
    return fail(`--email cloudflare (binding) requires --target worker; use resend/smtp off-Workers`);
  }

  const recipe: Recipe = { target, storage, email };
  if (existsSync(out) && !values.force) {
    return fail(`${out} already exists — pass --force to overwrite`);
  }
  writeFileSync(out, authModule(recipe));

  console.log(`\n✅ passwordless-auth: ${target} + ${storage} + ${email}\n`);
  for (const step of nextSteps(recipe, out)) console.log(`  • ${step}`);
  console.log(`\nSecret now:  passwordless-auth secret\n`);
  return 0;
}

function fail(msg: string): number {
  console.error(`error: ${msg}`);
  return 1;
}

process.exit(main(process.argv.slice(2)));