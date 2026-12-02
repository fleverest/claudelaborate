import { defineConfig } from "vitest/config";

// Plain Node, independent of the root config (which runs the Worker tests in
// the Workers pool).
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 30_000,
  },
});
