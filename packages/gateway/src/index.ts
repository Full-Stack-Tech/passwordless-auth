// SPDX-License-Identifier: AGPL-3.0-or-later
export { createGateway } from "./gateway.js";
export type { Gateway, GatewayConfig } from "./gateway.js";
export { serve } from "./serve.js";
export { defaultLoginScript } from "./asset.js";
export { isSafeReturnUrl } from "./safe-redirect.js";
export { mintIdentityToken } from "./jwt.js";
export type { JwtOptions } from "./jwt.js";
export { renderLoginPage } from "./login-page.js";