import { defineConfig } from "tsup";

export default defineConfig({
  // Only the server entry; the browser login bundle is built separately via
  // `bun run build:client` (see package.json) so @simplewebauthn/browser is
  // bundled for the page, not the Node server.
  entry: ["src/index.ts"],
  format: ["esm"],
  dts: true,
  clean: true,
  target: "es2022",
  platform: "node",
  external: ["@fullstacktechnyc/passwordless-core", "jose"],
});
