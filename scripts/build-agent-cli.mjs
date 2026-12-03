/**
 * Bundles the agent CLI into one file that needs nothing but Node 22, and
 * puts it with the web client's static files so the Worker serves it at
 * /agent/chat.mjs. Run after the packages and the web client are built.
 *
 * The bundle is not minified: whoever runs it should be able to read it.
 */
import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = fileURLToPath(new URL("..", import.meta.url));
const outDir = `${root}web/dist/agent`;
const outFile = `${outDir}/chat.mjs`;

/** The commit being built: GITHUB_SHA in CI, git otherwise, "+local" for uncommitted changes. */
function buildVersion() {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA.slice(0, 7);
  try {
    const run = (command) => execSync(command, { cwd: root, stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
    const hash = run("git rev-parse --short=7 HEAD");
    return run("git status --porcelain") === "" ? hash : `${hash}+local`;
  } catch {
    return "unknown";
  }
}

const version = buildVersion();
await mkdir(outDir, { recursive: true });
await build({
  entryPoints: [`${root}packages/chat-agent/dist/cli.js`],
  outfile: outFile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node22",
  minify: false,
  legalComments: "none",
  define: { __CLI_VERSION__: JSON.stringify(version) },
  logLevel: "warning",
});

const bytes = await readFile(outFile);
const digest = createHash("sha256").update(bytes).digest("hex");
await writeFile(`${outFile}.sha256`, `${digest}  chat.mjs\n`);
console.log(`agent CLI ${version}: web/dist/agent/chat.mjs, ${bytes.length} bytes, sha256 ${digest}`);
