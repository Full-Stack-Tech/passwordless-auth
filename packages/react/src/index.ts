// SPDX-License-Identifier: AGPL-3.0-or-later
export { AuthGate } from "./AuthGate.js";
export type { AuthGateProps } from "./AuthGate.js";
export { PasswordlessLogin } from "./PasswordlessLogin.js";
export type { PasswordlessLoginProps } from "./PasswordlessLogin.js";
export { PasskeyNudge } from "./PasskeyNudge.js";
export type { PasskeyNudgeProps } from "./PasskeyNudge.js";
export { PasskeyManager } from "./PasskeyManager.js";
export type { PasskeyManagerProps } from "./PasskeyManager.js";
export { OtpInput } from "./OtpInput.js";
export type { OtpInputProps } from "./OtpInput.js";
export { TwoFactorSetup } from "./TwoFactorSetup.js";
export type { TwoFactorSetupProps } from "./TwoFactorSetup.js";
export { useAuth } from "./useAuth.js";
export type { AuthStatus, UseAuth } from "./useAuth.js";
export { createClient, ClientError, isPasskeyCancellation } from "./client.js";
export type { PasswordlessClient, PasskeyInfo, PublicUser, SessionState, TotpEnrollment, AuthEvent, AuthEventType, LastMethod } from "./client.js";
export { encodeQr, qrToSvg } from "./qr.js";
export type { QrResult } from "./qr.js";