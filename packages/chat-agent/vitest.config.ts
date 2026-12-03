import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 60_000,
    // The suite starts a real `wrangler dev` in beforeAll, which can take a while on a cold CI runner.
    hookTimeout: 90_000,
  },
});
