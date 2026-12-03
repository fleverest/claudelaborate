import { execSync } from "node:child_process";
import { defineConfig } from "vite";

/**
 * The commit this build was made from, shown in the page header so that it is
 * easy to see which build is being served. CI gives the hash in GITHUB_SHA; a
 * local build asks git, and marks a build made from uncommitted changes.
 */
function buildVersion(): string {
  const fromCi = process.env.GITHUB_SHA;
  if (fromCi) return fromCi.slice(0, 7);
  try {
    const run = (command: string): string => execSync(command, { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    const hash = run("git rev-parse --short=7 HEAD");
    return run("git status --porcelain") === "" ? hash : `${hash}+local`;
  } catch {
    return "unknown";
  }
}

// Output goes to web/dist, which wrangler.jsonc serves as static assets.
export default defineConfig({
  base: "/",
  define: {
    __BUILD_VERSION__: JSON.stringify(buildVersion()),
  },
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
