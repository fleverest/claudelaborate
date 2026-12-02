import { defineConfig } from "vite";

// Output goes to web/dist, which wrangler.jsonc serves as static assets.
export default defineConfig({
  base: "/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    target: "es2022",
    // The polyfill would be the only inline-looking script; every browser
    // that has Ed25519/X25519 in WebCrypto supports modulepreload natively.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    sourcemap: false,
  },
});
