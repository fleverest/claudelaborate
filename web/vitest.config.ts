import { defineConfig } from "vitest/config";

// Plain Node; IndexedDB comes from fake-indexeddb (imported per test file).
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 60_000,
  },
});
