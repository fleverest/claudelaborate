/**
 * Starts the real Worker with `wrangler dev` on a free local port, so the
 * agent SDK can be tested end to end over a real WebSocket from Node (using
 * Node's global WebSocket, the SDK's default). Port 8787 is never used.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("../../../", import.meta.url));

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      server.close(() => (port === 8787 ? freePort().then(resolve, reject) : resolve(port)));
    });
  });
}

export interface DevServer {
  url: string;
  stop(): Promise<void>;
}

/** `creators`: the server's ROOM_CREATORS setting; by default anyone may create rooms. */
export async function startServer(options: { creators?: string } = {}): Promise<DevServer> {
  const port = await freePort();
  const persist = await mkdtemp(join(tmpdir(), "claudelaborate-wrangler-"));
  // wrangler.jsonc serves the web client from web/dist, which exists only after a web build.
  // These tests do not need it, so the server is given an empty assets directory instead.
  const assets = join(persist, "assets");
  await mkdir(assets);
  const child: ChildProcess = spawn(
    process.execPath,
    [join(repoRoot, "node_modules/wrangler/bin/wrangler.js"), "dev", "--port", String(port), "--inspector-port", String(await freePort()), "--ip", "127.0.0.1", "--persist-to", persist, "--assets", assets, "--show-interactive-dev-session=false", "--var", `ROOM_CREATORS:${options.creators ?? "*"}`],
    { cwd: repoRoot, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, WRANGLER_SEND_METRICS: "false" } },
  );
  let log = "";
  child.stdout?.on("data", (d) => (log += d));
  child.stderr?.on("data", (d) => (log += d));
  const url = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 60_000;
  for (;;) {
    try {
      const response = await fetch(`${url}/room/AAAAAAAAAAAAAAAAAAAAAA/health`);
      if (response.ok) break;
    } catch {
      // not up yet
    }
    if (child.exitCode !== null || Date.now() > deadline) {
      child.kill();
      throw new Error(`wrangler dev did not start:\n${log}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return {
    url,
    async stop() {
      child.kill("SIGTERM");
      await new Promise((resolve) => setTimeout(resolve, 200));
      await rm(persist, { recursive: true, force: true });
    },
  };
}
