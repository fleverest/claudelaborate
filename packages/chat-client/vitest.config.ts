import { defineConfig } from "vitest/config";

// Plain Node tests (portability checks). The integration tests against the
// real server run in the Workers pool via ../../vitest.client.config.ts.
export default defineConfig({
  test: {
    include: ["test/node/**/*.test.ts"],
    environment: "node",
    testTimeout: 60_000,
  },
});
