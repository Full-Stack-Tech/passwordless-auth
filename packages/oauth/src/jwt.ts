// SPDX-License-Identifier: AGPL-3.0-or-later
// Dependency-free RS256 id_token verification via a provider JWKS. WebCrypto only
// — no `jose`. Fetches the provider's signing keys (cached per Cache-Control),
// verifies the RSASSA-PKCS1-v1_5 signature, then checks iss / aud / exp / nonce.

interface Jwk {
  kty: string;
  kid?: string;
  n: string;
  e: string;
  alg?: string;
  use?: string;
}

export interface IdTokenClaims {
  iss: string;
  aud: string | string[];
  sub: string;
  exp: number;
  iat?: number;
  nonce?: string;
  email?: string;
  email_verified?: boolean;
  [k: string]: unknown;
}

export interface VerifyIdTokenOptions {
  jwksUri: string;
  /** Accepted `iss` values (Google publishes two spellings). */
  issuers: string[];
  /** Expected `aud` — our OAuth client id. */
  audience: string;
  /** Expected `nonce`; if set, the token's `nonce` MUST match exactly. */
  nonce?: string;
  /** Seconds of leeway on `exp` (default 60). */
  clockToleranceSec?: number;
  /** Override the current time (seconds); for tests. */
  now?: number;
}

/** Verify an RS256 id_token against a JWKS and validate its core claims.
 *  Returns the claims on success, or null on ANY failure (bad signature,
 *  unknown key, wrong issuer/audience, expired, or nonce mismatch). */
export async function verifyIdToken(idToken: string, opts: VerifyIdTokenOptions): Promise<IdTokenClaims | null> {
  const parts = idToken.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  let header: { alg?: string; kid?: string };
  let claims: IdTokenClaims;
  try {
    header = JSON.parse(b64urlToString(headerB64));
    claims = JSON.parse(b64urlToString(payloadB64));
  } catch {
    return null;
  }
  if (header.alg !== "RS256") return null;

  const jwk = await findKey(opts.jwksUri, header.kid);
  if (!jwk) return null;

  let ok: boolean;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      b64urlToBytes(sigB64),
      new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    );
  } catch {
    return null;
  }
  if (!ok) return null;

  // Signature is valid — now the claims.
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const leeway = opts.clockToleranceSec ?? 60;
  if (typeof claims.iss !== "string" || !opts.issuers.includes(claims.iss)) return null;
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(opts.audience)) return null;
  if (typeof claims.exp !== "number" || claims.exp + leeway <= now) return null;
  // If we asked for a nonce, the token must carry the exact same one.
  if (opts.nonce !== undefined && claims.nonce !== opts.nonce) return null;
  if (typeof claims.sub !== "string" || !claims.sub) return null;
  return claims;
}

// ---- JWKS fetch + cache ------------------------------------------------------

interface JwksCacheEntry {
  keys: Jwk[];
  expiresAt: number;
}
const jwksCache = new Map<string, JwksCacheEntry>();

async function findKey(jwksUri: string, kid?: string): Promise<Jwk | null> {
  let keys = await fetchJwks(jwksUri, false);
  if (!keys) return null;
  const pick = (ks: Jwk[]) => (kid ? (ks.find((k) => k.kid === kid) ?? null) : ks.length === 1 ? (ks[0] ?? null) : null);
  let found = pick(keys);
  // A `kid` we don't recognize usually means the provider rotated its signing
  // keys since we last cached. Refetch once, bypassing the cache, before giving up.
  if (!found && kid) {
    keys = await fetchJwks(jwksUri, true);
    if (keys) found = pick(keys);
  }
  return found;
}

async function fetchJwks(jwksUri: string, force: boolean): Promise<Jwk[] | null> {
  const now = Date.now();
  const cached = jwksCache.get(jwksUri);
  if (!force && cached && cached.expiresAt > now) return cached.keys;
  let res: Response;
  try {
    res = await fetch(jwksUri);
  } catch {
    return cached?.keys ?? null;
  }
  if (!res.ok) return cached?.keys ?? null;
  let body: { keys?: Jwk[] };
  try {
    body = (await res.json()) as { keys?: Jwk[] };
  } catch {
    return cached?.keys ?? null;
  }
  if (!Array.isArray(body.keys)) return cached?.keys ?? null;
  const maxAge = parseMaxAge(res.headers.get("cache-control")) ?? 3600;
  jwksCache.set(jwksUri, { keys: body.keys, expiresAt: now + maxAge * 1000 });
  return body.keys;
}

function parseMaxAge(cacheControl: string | null): number | null {
  if (!cacheControl) return null;
  const m = /max-age=(\d+)/.exec(cacheControl);
  return m ? Number(m[1]) : null;
}

// ---- base64url ---------------------------------------------------------------

function b64urlToBytes(s: string): Uint8Array<ArrayBuffer> {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlToString(s: string): string {
  return new TextDecoder().decode(b64urlToBytes(s));
}
