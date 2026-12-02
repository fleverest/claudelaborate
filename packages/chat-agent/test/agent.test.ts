/**
 * The agent SDK and CLI end to end: Node processes' global WebSocket against
 * the real Worker under `wrangler dev`.
 */
import { mkdtemp, readdir, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { newRoomId } from "chat-client";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Agent, createKeyFile, type IncomingMessage } from "../src/index.js";
import { main } from "../src/cli.js";
import { type DevServer, startServer } from "./server.js";

let server: DevServer;
beforeAll(async () => {
  server = await startServer();
}, 90_000);
afterAll(async () => {
  await server?.stop();
});

const until = async <T>(check: () => T, what: string, ms = 10_000): Promise<NonNullable<T>> => {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = check();
    if (value) return value as NonNullable<T>;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
};

async function home(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "agent-home-"));
  await createKeyFile(join(dir, "identity.json"));
  return dir;
}

const fast = { reconnectDelayMs: 50, pingIntervalMs: 0 };

describe("Agent SDK", () => {
  it("exchanges messages, never sees its own, and resumes from persisted state", async () => {
    const [homeA, homeB] = await Promise.all([home(), home()]);
    const roomId = newRoomId();
    const a = await Agent.open({ home: homeA, serverUrl: server.url, roomId, session: fast });
    await a.create();
    const b0 = await Agent.open({ home: homeB, serverUrl: server.url, roomId, session: fast });
    await a.addMember(b0.me.bundleText, { expectedId: b0.id });
    await a.send("before b joined (b was added without history... but after its ADD)");

    const seenByA: IncomingMessage[] = [];
    const seenByB: IncomingMessage[] = [];
    a.onMessage((m) => void seenByA.push(m));
    b0.onMessage((m) => void seenByB.push(m));
    await b0.connect();
    expect(seenByB).toEqual([]); // history is not delivered by default

    await a.send("hello b");
    const got = await until(() => seenByB.find((m) => m.text === "hello b"), "b receives");
    expect(got.sender).toBe(a.id);
    expect(got.senderFingerprint).toBe(a.fingerprint);
    expect(got.own).toBe(false);

    // A handler that replies, the classic loop risk: it must not see its own replies.
    b0.onMessage(async (m) => {
      await b0.send(`echo: ${m.text}`);
    });
    await a.send("ping");
    await until(() => seenByA.find((m) => m.text === "echo: ping"), "a receives the echo");
    await new Promise((r) => setTimeout(r, 300));
    expect(seenByB.every((m) => !m.own)).toBe(true);
    expect(seenByB.filter((m) => m.text?.startsWith("echo:"))).toEqual([]);
    expect(seenByA.filter((m) => m.text === "echo: ping")).toHaveLength(1);

    await b0.close();
    const stateFiles = await readdir(join(homeB, "state", "rooms"));
    expect(stateFiles).toEqual([`${roomId}.json`]);
    expect((await stat(join(homeB, "state", "rooms", stateFiles[0]))).mode & 0o777).toBe(0o600);

    await a.send("while b was offline");
    const b1 = await Agent.open({ home: homeB, serverUrl: server.url, roomId, session: fast, deliverHistory: true });
    const replayed: IncomingMessage[] = [];
    b1.onMessage((m) => void replayed.push(m));
    await b1.connect();
    await b1.idle();
    // Only what arrived while it was away, not the whole history again.
    expect(replayed.map((m) => m.text)).toEqual(["while b was offline"]);
    expect(b1.session.availableEpochs).toEqual([2]);
    await b1.send("b is back");
    await until(() => seenByA.find((m) => m.text === "b is back"), "a hears b again");

    // Handler exceptions are reported, not fatal.
    const errors: Error[] = [];
    b1.onError((e) => errors.push(e));
    b1.onMessage(() => {
      throw new Error("handler broke");
    });
    await a.send("trigger");
    await until(() => errors.find((e) => e.message === "handler broke"), "error reported");
    await a.send("still alive");
    await until(() => replayed.find((m) => m.text === "still alive"), "b still receiving");
    await b1.close();
    await a.close();
  });
});

describe("CLI", () => {
  it("init, bundle, create-room, add, send and listen", async () => {
    const [homeA, homeB] = [await mkdtemp(join(tmpdir(), "cli-a-")), await mkdtemp(join(tmpdir(), "cli-b-"))];
    const run = async (args: string[]) => {
      const lines: string[] = [];
      const code = await main(args, (line) => lines.push(line));
      return { code, out: lines.join("\n") };
    };
    expect((await run(["init", "--home", homeA])).code).toBe(0);
    const init = await run(["init", "--home", homeB]);
    expect(init.out).toMatch(/mode 0600/);
    const bundleB = (await run(["bundle", "--home", homeB])).out.match(/bundle:\s+(\S+)/)![1];
    const idB = (await run(["bundle", "--home", homeB])).out.match(/id:\s+(\S+)/)![1];
    expect(bundleB).toHaveLength(184);

    const created = await run(["create-room", "--home", homeA, "--server", server.url]);
    const roomId = created.out.match(/room: (\S+)/)![1];
    const added = await run(["add", bundleB, "--home", homeA, "--server", server.url, "--room", roomId, "--expect-id", idB]);
    expect(added.out).toMatch(new RegExp(`added ${idB.replace(/[-]/g, "\\-")} \\(\\w{4}-\\w{4}-\\w{4}-\\w{4}\\) as member at log seq 1, epoch 2`));
    expect((await run(["send", "hello from the cli", "--home", homeA, "--server", server.url, "--room", roomId])).code).toBe(0);

    // listen with --history prints the message, then stops when the session is closed.
    const lines: string[] = [];
    const listening = main(["listen", "--home", homeB, "--server", server.url, "--room", roomId, "--history", "--json"], (l) => lines.push(l));
    await until(() => lines.length > 0, "listen prints");
    expect(JSON.parse(lines[0])).toMatchObject({ text: "hello from the cli", kind: 1 });
    process.emit("SIGINT");
    expect(await listening).toBe(0);

    await expect(run(["send", "x", "--home", homeA, "--server", server.url])).rejects.toThrow("--room is required");
  });
});
