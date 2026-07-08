// SPDX-License-Identifier: AGPL-3.0-or-later
import { SignJWT } from "jose";
import type { User } from "@fullstacktechnyc/passwordless-core";

// Mints a short-lived HS256 identity token that the gateway forwards to backends
// (header X-Auth-Token). A backend can verify it with the shared secret to trust
// the identity without re-implementing auth. Signed with `jose` — an independent,
// widely-used library, keeping the sovereign posture.

export interface JwtOptions {
  issuer: string;
  audience?: string;
  ttlSeconds: number;
}

export async function mintIdentityToken(user: User, secret: string, opts: JwtOptions): Promise<string> {
  const key = new TextEncoder().encode(secret);
  let jwt = new SignJWT({ email: user.email, name: user.displayName ?? undefined })
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(user.id)
    .setIssuedAt()
    .setIssuer(opts.issuer)
    .setExpirationTime(`${opts.ttlSeconds}s`);
  if (opts.audience) jwt = jwt.setAudience(opts.audience);
  return jwt.sign(key);
}