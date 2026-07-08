import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm"],
  dts: true,
  clean: true,
  target: "es2022",
  platform: "browser",
  external: ["react", "react/jsx-runtime"],
  banner: { js: '"use client";' },
});
