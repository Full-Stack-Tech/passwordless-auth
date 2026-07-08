import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/cli.ts"],
  format: ["esm"],
  dts: false,
  clean: true,
  target: "es2022",
  platform: "node",
  external: ["@fullstacktechnyc/passwordless-storage-sql"],
  banner: { js: "#!/usr/bin/env node" },
});
