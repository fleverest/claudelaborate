import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

// chat-client sessions against the real Room Durable Object, in the Workers
// pool. Separate from vitest.config.ts so the server suite is unchanged.
export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: { compatibilityDate: "2026-08-22" },
    }),
  ],
  test: {
    include: ["packages/chat-client/test/integration/**/*.test.ts"],
    testTimeout: 30_000,
  },
});
