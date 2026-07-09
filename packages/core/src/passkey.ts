// SPDX-License-Identifier: AGPL-3.0-or-later
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { base64urlDecode, base64urlEncode, encodeUtf8, randomToken } from "./crypto.js";
import { AuthError } from "./types.js";
import type { Credential, StorageAdapter, User } from "./types.js";

// WebAuthn passkey ceremonies. The ONLY module that touches @simplewebauthn.
// Everything crosses our own types (User, Credential) so the dependency stays
// swappable behind the package boundary.
//
// Challenges are persisted as short-lived verification rows (type
// "webauthn_*"), looked up by an id carried in an HttpOnly cookie. We store the
// challenge in `data`; the `hash` field is unused for ceremonies (the browser's
// signed response is verified against the stored challenge, not a shared secret).

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

interface RpParams {
  rpID: string;
  rpName: string;
  origin: string | string[];
  /** Default "required" — a passkey only counts as a strong factor with UV. */
  userVerification?: "required" | "preferred" | "discouraged";
}

// ---- registration (add a passkey to an authenticated account) --------------

export async function startPasskeyRegistration(
  storage: StorageAdapter,
  rp: RpParams,
  user: User,
  now = Date.now(),
): Promise<{ options: PublicKeyCredentialCreationOptionsJSON; challengeId: string }> {
  const existing = await storage.getCredentialsByUserId(user.id);
  const options = await generateRegistrationOptions({
    rpName: rp.rpName,
    rpID: rp.rpID,
    userID: encodeUtf8(user.id),
    userName: user.email,
    userDisplayName: user.displayName ?? user.email,
    attestationType: "none",
    // Passkeys: resident/discoverable; require user verification by default.
    authenticatorSelection: {
      residentKey: "required",
      userVerification: rp.userVerification ?? "required",
    },
    excludeCredentials: existing.map((c) => ({
      id: c.id,
      transports: c.transports as AuthenticatorTransportsHint,
    })),
  });

  const challengeId = await persistChallenge(
    storage,
    "webauthn_registration",
    user.id,
    options.challenge,
    now,
  );
  return { options, challengeId };
}

export async function finishPasskeyRegistration(
  storage: StorageAdapter,
  rp: RpParams,
  input: { userId: string; challengeId: string; response: unknown; deviceName?: string },
  now = Date.now(),
): Promise<Credential> {
  const expectedChallenge = await takeChallenge(storage, "webauthn_registration", input.challengeId, input.userId, now);

  const verification = await verifyRegistrationResponse({
    response: input.response as RegistrationResponseJSON,
    expectedChallenge,
    expectedOrigin: rp.origin,
    expectedRPID: rp.rpID,
    requireUserVerification: (rp.userVerification ?? "required") === "required",
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new AuthError("invalid_token", "Passkey registration could not be verified.", 400);
  }

  const { credential } = verification.registrationInfo;
  const stored = await storage.createCredential({
    id: credential.id,
    userId: input.userId,
    publicKey: base64urlEncode(credential.publicKey),
    counter: credential.counter,
    transports: credential.transports,
    deviceName: input.deviceName ?? null,
    createdAt: now,
    lastUsedAt: now,
  });
  return stored;
}

// ---- authentication (usernameless / discoverable login) --------------------

export async function startPasskeyAuthentication(
  storage: StorageAdapter,
  rp: RpParams,
  now = Date.now(),
): Promise<{ options: PublicKeyCredentialRequestOptionsJSON; challengeId: string }> {
  const options = await generateAuthenticationOptions({
    rpID: rp.rpID,
    userVerification: rp.userVerification ?? "required",
    // Empty allowCredentials -> the browser offers all discoverable passkeys.
  });
  const challengeId = await persistChallenge(storage, "webauthn_authentication", "*", options.challenge, now);
  return { options, challengeId };
}

export async function finishPasskeyAuthentication(
  storage: StorageAdapter,
  rp: RpParams,
  input: { challengeId: string; response: unknown },
  now = Date.now(),
): Promise<{ user: User; credential: Credential }> {
  const expectedChallenge = await takeChallenge(storage, "webauthn_authentication", input.challengeId, "*", now);
  const response = input.response as AuthenticationResponseJSON;

  const credential = await storage.getCredentialById(response.id);
  if (!credential) throw new AuthError("not_found", "Unknown passkey.", 400);

  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: rp.origin,
    expectedRPID: rp.rpID,
    credential: {
      id: credential.id,
      publicKey: base64urlDecode(credential.publicKey),
      counter: credential.counter,
      transports: credential.transports as AuthenticatorTransportsHint,
    },
    requireUserVerification: (rp.userVerification ?? "required") === "required",
  });

  if (!verification.verified) {
    throw new AuthError("invalid_token", "Passkey authentication failed.", 400);
  }

  // Persist the advanced signature counter for clone detection.
  await storage.updateCredentialCounter(credential.id, verification.authenticationInfo.newCounter, now);

  const user = await storage.getUserById(credential.userId);
  if (!user) throw new AuthError("not_found", "Account not found.", 400);
  return { user, credential };
}

// ---- challenge persistence helpers -----------------------------------------

async function persistChallenge(
  storage: StorageAdapter,
  type: "webauthn_registration" | "webauthn_authentication",
  identifier: string,
  challenge: string,
  now: number,
): Promise<string> {
  const id = randomToken(16);
  await storage.createVerification({
    id,
    identifier,
    type,
    hash: "", // unused for ceremonies
    expiresAt: now + CHALLENGE_TTL_MS,
    attempts: 0,
    createdAt: now,
    data: challenge,
  });
  return id;
}

async function takeChallenge(
  storage: StorageAdapter,
  type: "webauthn_registration" | "webauthn_authentication",
  id: string,
  expectedIdentifier: string,
  now: number,
): Promise<string> {
  const v = await storage.getVerification(id);
  if (!v || v.type !== type || v.expiresAt < now || !v.data) {
    throw new AuthError("expired", "This passkey request expired. Try again.", 400);
  }
  if (expectedIdentifier !== "*" && v.identifier !== expectedIdentifier) {
    throw new AuthError("bad_request", "Passkey request mismatch.", 400);
  }
  await storage.deleteVerification(id);
  return v.data;
}

// `transports` on stored credentials is a loose string[]; @simplewebauthn wants
// its own hint union. We narrow at the boundary rather than leak its types out.
type AuthenticatorTransportsHint = Parameters<
  typeof generateAuthenticationOptions
>[0] extends { allowCredentials?: Array<{ transports?: infer T }> }
  ? T
  : never;