// Bundles the virtual phone into one file Node runs directly. The expo
// modules are swapped for the shims beside this file; nothing in src/ changes.
import { fileURLToPath } from "node:url";
import { build } from "rolldown";

const here = (p) => fileURLToPath(new URL(p, import.meta.url));

await build({
  input: here("./virtual-phone.ts"),
  platform: "node",
  resolve: {
    alias: {
      "@": here("../src"),
      "expo-secure-store": here("./shims/expo-secure-store.ts"),
      "expo-crypto": here("./shims/expo-crypto.ts"),
      "expo-device": here("./shims/expo-device.ts"),
    },
  },
  output: { file: process.argv[2] ?? here("./dist/virtual-phone.mjs"), format: "esm" },
});
