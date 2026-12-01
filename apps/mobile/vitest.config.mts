import { defineConfig } from "vitest/config";

// Only the pure modules (protocol, crypto, pairing, approvals) are unit tested
// here. Anything that imports react-native or an expo module needs a device.
export default defineConfig({
  test: { include: ["src/**/*.test.ts"], environment: "node" },
  resolve: { alias: { "@": new URL("./src", import.meta.url).pathname } },
});
