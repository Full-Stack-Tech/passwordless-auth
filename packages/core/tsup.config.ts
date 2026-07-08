import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/testing.ts"],
  format: ["esm"],
  dts: true,
  clean: true,
  // Web-standard APIs only in the shipped core (WebCrypto, fetch). Keep it
  // runnable on Workers/Deno/Bun/Node without a Node-specific build.
  target: "es2022",
  platform: "neutral",
});
