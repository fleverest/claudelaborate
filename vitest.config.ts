import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      // The runtime bundled with this pool is older than the compatibility
      // date in wrangler.jsonc, so tests run at the newest date it supports.
      miniflare: { compatibilityDate: "2026-08-22", bindings: { ROOM_CREATORS: "*" } },
    }),
  ],
  test: { include: ["test/**/*.test.ts"] },
});
