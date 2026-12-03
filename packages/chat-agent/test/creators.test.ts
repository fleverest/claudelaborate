/**
 * A server that lets only some keys create rooms (ROOM_CREATORS): a listed key
 * creates as usual, any other is refused with `create_closed`, and an unlisted
 * key can still ask to join and be let in.
 */
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { main } from "../src/cli.js";
import { type DevServer, startServer } from "./server.js";

const run = async (args: string[]) => {
  const lines: string[] = [];
  const code = await main(args, (line) => lines.push(line));
  return { code, lines, out: lines.join("\n") };
};

async function identity(): Promise<{ home: string; print: string }> {
  const home = await mkdtemp(join(tmpdir(), "cli-creators-"));
  const init = await run(["init", "--home", home]);
  return { home, print: init.lines.find((l) => l.startsWith("fingerprint:"))!.split(/\s+/)[1] };
}

let server: DevServer;
let creator: { home: string; print: string };
beforeAll(async () => {
  creator = await identity();
  // Upper case and stray separators, as an operator might paste them.
  server = await startServer({ creators: ` ${creator.print.toUpperCase()},, 0000-0000-0000-0000 ` });
}, 90_000);
afterAll(async () => {
  await server?.stop();
});

describe("ROOM_CREATORS", () => {
  it("lets a listed key create a room, refuses others, and still lets them join", async () => {
    const other = await identity();
    await expect(run(["create-room", "--home", other.home, "--server", server.url])).rejects.toMatchObject({ code: "create_closed" });

    const created = await run(["create-room", "--home", creator.home, "--server", server.url]);
    expect(created.code).toBe(0);
    const link = `${server.url}/#/r/${created.lines[0].split(" ")[1]}`;

    expect((await run(["join", "--home", other.home, "--link", link])).code).toBe(0);
    await run(["approve", other.print, "--home", creator.home, "--link", link]);
    expect((await run(["members", "--home", other.home, "--link", link])).lines[0]).toBe("2 members, epoch 2:");
  }, 60_000);
});
