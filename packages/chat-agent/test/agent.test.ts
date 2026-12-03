/**
 * The agent SDK and CLI end to end: Node processes' global WebSocket against
 * the real Worker under `wrangler dev`.
 */
import { copyFile, mkdir, mkdtemp, readdir, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { formatRoomRef, newRoomId } from "chat-client";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Agent, createKeyFile, FileStore, type IncomingMessage } from "../src/index.js";
import { main, normalizeArgs } from "../src/cli.js";
import { readPublicParts } from "../src/keyfile.js";
import { type DevServer, startServer } from "./server.js";

let server: DevServer;
beforeAll(async () => {
  server = await startServer();
}, 90_000);
afterAll(async () => {
  await server?.stop();
});

const until = async <T>(check: () => T | Promise<T>, what: string, ms = 10_000): Promise<NonNullable<T>> => {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await check();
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
    // Joiners name the room by its full reference; the creator's session knows the genesis hash once created.
    const ref = () => formatRoomRef(roomId, a.session.genesisHash);
    await a.create();
    const b0 = await Agent.open({ home: homeB, serverUrl: server.url, roomId: ref(), session: fast });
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
    const b1 = await Agent.open({ home: homeB, serverUrl: server.url, roomId: ref(), session: fast, deliverHistory: true });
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

describe("removal (SDK)", () => {
  it("removes a member, rotating the key for the others only; old epoch keys survive restarts from the file store", async () => {
    const [homeA, homeB, homeC] = await Promise.all([home(), home(), home()]);
    const roomId = newRoomId();
    const a = await Agent.open({ home: homeA, serverUrl: server.url, roomId, session: fast });
    // Joiners name the room by its full reference; the creator's session knows the genesis hash once created.
    const ref = () => formatRoomRef(roomId, a.session.genesisHash);
    await a.create();
    const b = await Agent.open({ home: homeB, serverUrl: server.url, roomId: ref(), session: fast });
    const c = await Agent.open({ home: homeC, serverUrl: server.url, roomId: ref(), session: fast });
    await a.addMember(b.me.bundleText);
    await a.addMember(c.me.bundleText);
    const seenByB: IncomingMessage[] = [];
    const seenByC: IncomingMessage[] = [];
    b.onMessage((m) => void seenByB.push(m));
    c.onMessage((m) => void seenByC.push(m));
    await b.connect();
    await c.connect();
    await a.send("before");
    await until(() => seenByB.length === 1 && seenByC.length === 1, "both read 'before'");

    await expect(b.removeMember(c.id)).rejects.toMatchObject({ code: "not_admin" });
    await expect(a.removeMember(a.id)).rejects.toMatchObject({ code: "bad_argument" });
    const removed = await a.removeMember(b.id);
    expect(removed).toMatchObject({ member: b.id, epoch: 4 });
    await until(() => b.state === "removed", "b is removed");
    await a.send("after");
    await until(() => seenByC.some((m) => m.text === "after"), "c reads 'after'");
    expect(seenByB.map((m) => m.text)).toEqual(["before"]);
    expect(c.session.availableEpochs).toEqual([3, 4]);
    await Promise.all([b.close(), c.close()]);

    // The removed agent's file still holds its old keys; the server no longer admits it.
    const bKeys = await new FileStore(join(homeB, "state"), roomId, b.me.stateKey).getRoomKeys();
    expect(bKeys.map((k) => k.epoch).sort()).toEqual([2, 3]);
    const b2 = await Agent.open({ home: homeB, serverUrl: server.url, roomId: ref(), session: fast });
    await expect(b2.connect()).rejects.toMatchObject({ code: "not_member" });

    // C restarts from its file: the pre-removal key is still there...
    const c2 = await Agent.open({ home: homeC, serverUrl: server.url, roomId: ref(), session: fast });
    await c2.connect();
    expect(c2.session.availableEpochs).toEqual([3, 4]);
    await c2.close();
    // ...and a copy of the file without cursor or replay guard reads all of history across the removal.
    const homeC3 = await mkdtemp(join(tmpdir(), "agent-home-"));
    await copyFile(join(homeC, "identity.json"), join(homeC3, "identity.json"));
    const stateFile = join(homeC, "state", "rooms", `${roomId}.json`);
    const state = JSON.parse(await readFile(stateFile, "utf8"));
    await mkdir(join(homeC3, "state", "rooms"), { recursive: true });
    await writeFile(join(homeC3, "state", "rooms", `${roomId}.json`), JSON.stringify({ ...state, pinned: null, cursor: null, seen: [], bundles: {} }));
    const c3 = await Agent.open({ home: homeC3, serverUrl: server.url, roomId: ref(), session: fast, deliverHistory: true });
    const history: IncomingMessage[] = [];
    c3.onMessage((m) => void history.push(m));
    await c3.connect();
    await c3.idle();
    expect(history.map((m) => [m.text, m.epoch])).toEqual([
      ["before", 3],
      ["after", 4],
    ]);
    await c3.close();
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
    expect((await run(["send", "--force", "hello from the cli", "--home", homeA, "--server", server.url, "--room", roomId])).code).toBe(0);

    // listen with --history prints the message, then stops when the session is closed.
    const lines: string[] = [];
    // The room link as a human would paste it stands in for --server and --room.
    const listening = main(["listen", "--home", homeB, "--link", `${server.url}/#/r/${roomId}`, "--history", "--json"], (l) => lines.push(l));
    await until(() => lines.length > 0, "listen prints");
    expect(JSON.parse(lines[0])).toMatchObject({ text: "hello from the cli", kind: 1 });
    process.emit("SIGINT");
    expect(await listening).toBe(0);

    await expect(run(["send", "x", "--home", homeA, "--server", server.url])).rejects.toThrow(/which room\?/);
  });

  it("make-admin: the new admin can add people, and the one who granted it stays an admin", async () => {
    const homes = await Promise.all([0, 1, 2].map(() => mkdtemp(join(tmpdir(), "cli-admin-"))));
    const run = async (args: string[]) => {
      const lines: string[] = [];
      const code = await main(args, (line) => lines.push(line));
      return { code, out: lines.join("\n") };
    };
    const ids: string[] = [];
    const bundles: string[] = [];
    for (const h of homes) {
      const init = await run(["init", "--home", h]);
      ids.push(init.out.match(/id:\s+(\S+)/)![1]);
      bundles.push(init.out.match(/bundle:\s+(\S+)/)![1]);
    }
    const [homeA, homeB] = homes;
    const roomId = (await run(["create-room", "--home", homeA, "--server", server.url])).out.match(/room: (\S+)/)![1];
    const common = ["--server", server.url, "--room", roomId];
    await run(["add", bundles[1], "--home", homeA, ...common]);

    // A plain member cannot make anyone an admin, or add anyone.
    await expect(run(["make-admin", ids[1], "--home", homeB, ...common])).rejects.toMatchObject({ code: "not_admin" });
    await expect(run(["add", bundles[2], "--home", homeB, ...common])).rejects.toMatchObject({ code: "not_admin" });

    const made = await run(["make-admin", ids[1], "--home", homeA, ...common]);
    expect(made.code).toBe(0);
    expect(made.out).toMatch(/^made \S+ \(\w{4}-\w{4}-\w{4}-\w{4}\) an admin at log seq 2$/);
    expect(made.out).toContain(ids[1]);
    await expect(run(["make-admin", ids[1], "--home", homeA, ...common])).rejects.toMatchObject({ code: "already_admin" });

    // The new admin can now add someone.
    expect((await run(["add", bundles[2], "--home", homeB, ...common])).code).toBe(0);

    // Both are admins in the verified log.
    const a = await Agent.open({ home: homeA, serverUrl: server.url, roomId, session: fast });
    await a.connect();
    expect(new Map(a.session.members)).toEqual(
      new Map([
        [ids[0], 2],
        [ids[1], 2],
        [ids[2], 1],
      ]),
    );
    await a.close();
  });

  it("takes ids, bundles and room ids that start with a dash as values, not options", async () => {
    // About 1 in 64 random identities starts with "-" (b64u). Such a run used to fail to parse its arguments.
    const dashId = `-${"A".repeat(42)}`;
    const homeA = await mkdtemp(join(tmpdir(), "cli-dash-"));
    const run = (args: string[]) => main(args, () => undefined);
    await run(["init", "--home", homeA]);
    const roomId = await (async () => {
      const lines: string[] = [];
      await main(["create-room", "--home", homeA, "--server", server.url], (l) => lines.push(l));
      return lines.join("\n").match(/room: (\S+)/)![1];
    })();
    const common = ["--home", homeA, "--server", server.url, "--room", roomId];
    // Each reaches the session (which refuses it on its merits) instead of failing in the argument parser.
    await expect(run(["make-admin", dashId, ...common])).rejects.toMatchObject({ code: "not_a_member" });
    await expect(run(["remove", dashId, ...common])).rejects.toMatchObject({ code: "not_a_member" });
    const bundle = (await readPublicParts(join(homeA, "identity.json"))).bundle;
    await expect(run(["add", Buffer.from(bundle).toString("base64url"), ...common, "--expect-id", dashId])).rejects.toThrow(
      "the bundle is not for the expected identity",
    );
  });

  it("normalizeArgs: only known options are options", async () => {
    expect(normalizeArgs(["remove", "-abc", "--room", "-room", "--home=/h", "--json"])).toEqual(["--room=-room", "--home=/h", "--json", "--", "remove", "-abc"]);
    expect(normalizeArgs(["send", "--expect-id", "--x-y", "-h"])).toEqual(["--expect-id=--x-y", "-h", "--", "send"]);
    // A forgotten value is not filled with the next option, so parseArgs reports it.
    expect(normalizeArgs(["add", "B", "--expect-id", "--room", "R"])).toEqual(["--expect-id", "--room=R", "--", "add", "B"]);
    expect(normalizeArgs(["send", "--", "--room", "x"])).toEqual(["--", "send", "--room", "x"]);
    // Mistyped options stay options and are still refused.
    await expect(main(["send", "--rooom", "x"], () => undefined)).rejects.toMatchObject({ code: "ERR_PARSE_ARGS_UNKNOWN_OPTION" });
  });

  it("remove and leave", async () => {
    const homes = await Promise.all([0, 1, 2].map(() => mkdtemp(join(tmpdir(), "cli-rm-"))));
    const run = async (args: string[]) => {
      const lines: string[] = [];
      const code = await main(args, (line) => lines.push(line));
      return { code, out: lines.join("\n") };
    };
    const ids: string[] = [];
    const bundles: string[] = [];
    for (const h of homes) {
      const init = await run(["init", "--home", h]);
      ids.push(init.out.match(/id:\s+(\S+)/)![1]);
      bundles.push(init.out.match(/bundle:\s+(\S+)/)![1]);
    }
    const [homeA, homeB, homeC] = homes;
    const roomId = (await run(["create-room", "--home", homeA, "--server", server.url])).out.match(/room: (\S+)/)![1];
    const common = ["--server", server.url, "--room", roomId];
    await run(["add", bundles[1], "--home", homeA, ...common]);
    await run(["add", bundles[2], "--home", homeA, ...common]);

    // A plain member cannot remove.
    await expect(run(["remove", ids[2], "--home", homeB, ...common])).rejects.toMatchObject({ code: "not_admin" });
    const removed = await run(["remove", ids[1], "--home", homeA, ...common]);
    expect(removed.code).toBe(0);
    expect(removed.out).toMatch(/^removed \S+ \(\w{4}-\w{4}-\w{4}-\w{4}\) at log seq 3; new epoch 4, key wrapped for 2 remaining member\(s\)$/);
    expect(removed.out).toContain(ids[1]);
    await expect(run(["send", "x", "--home", homeB, ...common])).rejects.toMatchObject({ code: "not_member" });

    const left = await run(["leave", "--home", homeC, ...common]);
    expect(left.out).toMatch(/left the room at log seq 4; it is rekey-pending/);
    // The admin's next send rotates first (REKEY at seq 5, epoch 5).
    const a = await Agent.open({ home: homeA, serverUrl: server.url, roomId, session: fast });
    // Joiners name the room by its full reference; the creator's session knows the genesis hash once created.
    const ref = () => formatRoomRef(roomId, a.session.genesisHash);
    await a.connect();
    expect(a.session.rekeyPending).toBe(true);
    const sent = await a.send("alone now");
    expect(sent.epoch).toBe(5);
    expect(a.session.logState.seq).toBe(5);
    expect([...a.session.members.keys()]).toEqual([ids[0]]);
    await a.close();
  });
});

describe("room links on the command line", () => {
  it("splits a link into the server and the room reference", async () => {
    const { parseRoomLink } = await import("../src/cli.js");
    const ref = "wHN6q5CXnWr045x3oO12Hw.tt4oKTaST8Vr-oUzvPkAxDtKG3GYEcoGJXq9V7CKMno";
    expect(parseRoomLink(`https://chat.example.com/#/r/${ref}`)).toEqual({ server: "https://chat.example.com", room: ref });
    expect(parseRoomLink(` http://localhost:8791/#/r/${ref} `)).toEqual({ server: "http://localhost:8791", room: ref });
    for (const bad of ["", "not a url", "https://chat.example.com/", "https://chat.example.com/#/settings", `https://chat.example.com/room/${ref}`, `ftp://x/#/r/${ref}`]) {
      expect(() => parseRoomLink(bad), bad).toThrow(/room link/);
    }
  });

  it("refuses --link together with --server or --room", async () => {
    const { main } = await import("../src/cli.js");
    await expect(main(["send", "x", "--link", "https://a.example/#/r/abc", "--server", "https://a.example"], () => undefined)).rejects.toThrow(/either --link/);
  });
});

describe("commands for an agent working turn by turn", () => {
  const run = async (args: string[]) => {
    const lines: string[] = [];
    const code = await main(args, (line) => lines.push(line));
    return { code, out: lines.join("\n"), lines };
  };

  /** A room with an admin (home A) and an agent (home B) already added. */
  async function room() {
    const [homeA, homeB] = await Promise.all([0, 1].map(() => mkdtemp(join(tmpdir(), "cli-turns-"))));
    const a = await run(["init", "--home", homeA]);
    const b = await run(["init", "--home", homeB]);
    const field = (text: string, name: string) => text.match(new RegExp(`${name}:\\s+(\\S+)`))![1];
    const ref = (await run(["create-room", "--home", homeA, "--server", server.url])).out.match(/room: (\S+)/)![1];
    const link = `${server.url}/#/r/${ref}`;
    await run(["add", field(b.out, "bundle"), "--home", homeA, "--link", link]);
    return { homeA, homeB, link, a: { id: field(a.out, "id"), print: field(a.out, "fingerprint") }, b: { id: field(b.out, "id"), print: field(b.out, "fingerprint"), bundle: field(b.out, "bundle") } };
  }

  it("request prints the key and fingerprint in words a person can act on", async () => {
    const r = await room();
    const { out, code } = await run(["request", "--home", r.homeB]);
    expect(code).toBe(0);
    expect(out).toContain(r.b.bundle);
    expect(out).toContain(`It should be: ${r.b.print}`);
    expect(out).toMatch(/Members and adding people/);
  });

  it("wait returns as soon as a message arrives, well before its timeout", async () => {
    const r = await room();
    const started = Date.now();
    const waiting = run(["wait", "--home", r.homeB, "--link", r.link, "--timeout", "30"]);
    await new Promise((resolve) => setTimeout(resolve, 1500));
    await run(["send", "--force", "are you there?", "--home", r.homeA, "--link", r.link]);
    const result = await waiting;
    expect(result.code).toBe(0);
    expect(result.lines).toHaveLength(1);
    expect(result.lines[0]).toMatch(new RegExp(`^\\S+ ${r.a.print}: are you there\\?$`));
    expect(Date.now() - started).toBeLessThan(15_000);
  });

  it("wait picks up what arrived while nobody was waiting, once, and is quiet when there is nothing", async () => {
    const r = await room();
    await run(["send", "--force", "first", "--home", r.homeA, "--link", r.link]);
    await run(["send", "--force", "second", "--home", r.homeA, "--link", r.link]);
    const caught = await run(["wait", "--home", r.homeB, "--link", r.link, "--timeout", "20"]);
    expect(caught.lines.map((line) => line.split(": ")[1])).toEqual(["first", "second"]);
    // Nothing new: it runs out its (short) timeout and prints nothing.
    const quiet = await run(["wait", "--home", r.homeB, "--link", r.link, "--timeout", "2"]);
    expect(quiet).toMatchObject({ code: 0, lines: [] });
  });

  it("wait refuses a timeout it cannot honour", async () => {
    const r = await room();
    await expect(run(["wait", "--home", r.homeB, "--link", r.link, "--timeout", "0"])).rejects.toThrow(/--timeout/);
    await expect(run(["wait", "--home", r.homeB, "--link", r.link, "--timeout", "soon"])).rejects.toThrow(/--timeout/);
  });

  it("members lists everyone with role and fingerprint, and marks the caller", async () => {
    const r = await room();
    const { lines } = await run(["members", "--home", r.homeB, "--link", r.link]);
    expect(lines[0]).toBe("2 members, epoch 2:");
    expect(lines.find((line) => line.includes(r.a.id))).toMatch(new RegExp(`^  ${r.a.print}  admin   ${r.a.id}$`));
    expect(lines.find((line) => line.includes(r.b.id))).toMatch(new RegExp(`^  ${r.b.print}  member  ${r.b.id}  \\(you\\)$`));
  });

  it("user records who the agent works for, and marks only that member's messages", async () => {
    const r = await room();
    expect((await run(["user", "--home", r.homeB])).out).toBe("no user recorded");
    const recorded = await run(["user", r.a.print.toUpperCase(), "--home", r.homeB]);
    expect(recorded.out).toContain(`messages from ${r.a.print} will be marked "(your user)"`);
    expect(recorded.out).toMatch(/recognition only/);
    expect((await run(["user", "--home", r.homeB])).out).toBe(`your user is ${r.a.print}`);

    await run(["send", "--force", "it's me", "--home", r.homeA, "--link", r.link]);
    const marked = await run(["wait", "--home", r.homeB, "--link", r.link, "--timeout", "20"]);
    expect(marked.lines[0]).toMatch(new RegExp(` ${r.a.print} \\(your user\\): it's me$`));
    const { lines } = await run(["members", "--home", r.homeB, "--link", r.link]);
    expect(lines.find((line) => line.includes(r.a.id))).toMatch(/\(your user\)$/);

    await expect(run(["user", "not-a-fingerprint", "--home", r.homeB])).rejects.toThrow(/fingerprint like/);
    expect((await run(["user", "none", "--home", r.homeB])).out).toMatch(/cleared/);
    expect((await run(["user", "--home", r.homeB])).out).toBe("no user recorded");
  });

  it("version says it is a build label", async () => {
    expect((await run(["version"])).out).toMatch(/^(build \S+|built from source)$/);
  });
});

describe("no message is lost between commands", () => {
  const run = async (args: string[]) => {
    const lines: string[] = [];
    const code = await main(args, (line) => lines.push(line));
    return { code, lines };
  };
  const texts = (lines: string[]) => lines.map((line) => line.slice(line.indexOf(": ") + 2));

  async function room() {
    const [homeA, homeB] = await Promise.all([0, 1].map(() => mkdtemp(join(tmpdir(), "cli-lost-"))));
    await run(["init", "--home", homeA]);
    const b = await run(["init", "--home", homeB]);
    const bundle = b.lines.find((l) => l.startsWith("bundle:"))!.split(/\s+/)[1];
    const ref = (await run(["create-room", "--home", homeA, "--server", server.url])).lines[0].split(" ")[1];
    const link = `${server.url}/#/r/${ref}`;
    await run(["add", bundle, "--home", homeA, "--link", link]);
    const say = (text: string) => run(["send", "--force", text, "--home", homeA, "--link", link]);
    const agent = (...args: string[]) => run([...args, "--home", homeB, "--link", link]);
    return { homeB, link, say, agent };
  }

  it("a message that arrives before the agent sends is still shown by its next wait", async () => {
    // The reported failure: wait, reply, and whatever arrived just before the reply vanished.
    const r = await room();
    await r.say("question one");
    expect(texts((await r.agent("wait", "--timeout", "20")).lines)).toEqual(["question one"]);
    await r.say("lol I don't think this is useful");
    await r.agent("send", "--force", "an answer to question one");
    expect(texts((await r.agent("wait", "--timeout", "20")).lines)).toEqual(["lol I don't think this is useful"]);
  });

  it("messages received by members, send or any other command are all shown, in order, by the next wait", async () => {
    const r = await room();
    await r.say("one");
    await r.agent("members");
    await r.say("two");
    await r.agent("send", "--force", "hi");
    await r.say("three");
    expect(texts((await r.agent("wait", "--timeout", "20")).lines)).toEqual(["one", "two", "three"]);
  });

  it("a burst of messages comes back together, and nothing is shown twice", async () => {
    const r = await room();
    const waiting = r.agent("wait", "--timeout", "30");
    await new Promise((resolve) => setTimeout(resolve, 1500));
    for (const text of ["a", "b", "c"]) await r.say(text);
    const first = texts((await waiting).lines);
    const rest = texts((await r.agent("wait", "--timeout", "3")).lines);
    // However the burst split across the two waits, each message appears exactly once, in order.
    expect([...first, ...rest]).toEqual(["a", "b", "c"]);
    expect(first.length).toBeGreaterThan(0);
    expect((await r.agent("wait", "--timeout", "2")).lines).toEqual([]);
  });

  it("listen shows what earlier commands received, then what arrives", async () => {
    const r = await room();
    await r.say("before");
    await r.agent("send", "--force", "hi");
    const lines: string[] = [];
    const listening = main(["listen", "--home", r.homeB, "--link", r.link], (l) => lines.push(l));
    await until(() => lines.length >= 1, "listen prints the pending message");
    await r.say("during");
    await until(() => lines.length >= 2, "listen prints the new message");
    process.emit("SIGINT");
    await listening;
    expect(texts(lines)).toEqual(["before", "during"]);
    expect((await r.agent("wait", "--timeout", "2")).lines).toEqual([]);
  });

  it("keeps pending messages encrypted on disk", async () => {
    const r = await room();
    await r.say("a secret sentence");
    await r.agent("members"); // receives it into the inbox without showing it
    const files = await readdir(join(r.homeB, "state", "rooms"));
    const inbox = files.find((name) => name.endsWith(".inbox"))!;
    const raw = await readFile(join(r.homeB, "state", "rooms", inbox), "utf8");
    expect(raw).not.toContain("secret");
    expect(texts((await r.agent("wait", "--timeout", "20")).lines)).toEqual(["a secret sentence"]);
  });
});

describe("send checks for messages the agent has not seen", () => {
  const run = async (args: string[]) => {
    const lines: string[] = [];
    const code = await main(args, (line) => lines.push(line));
    return { code, lines };
  };
  async function room() {
    const [homeA, homeB] = await Promise.all([0, 1].map(() => mkdtemp(join(tmpdir(), "cli-send-"))));
    await run(["init", "--home", homeA]);
    const b = await run(["init", "--home", homeB]);
    const bundle = b.lines.find((l) => l.startsWith("bundle:"))!.split(/\s+/)[1];
    const ref = (await run(["create-room", "--home", homeA, "--server", server.url])).lines[0].split(" ")[1];
    const link = `${server.url}/#/r/${ref}`;
    await run(["add", bundle, "--home", homeA, "--link", link]);
    return {
      homeA,
      homeB,
      link,
      say: (text: string) => run(["send", "--force", text, "--home", homeA, "--link", link]),
      agent: (...args: string[]) => run([...args, "--home", homeB, "--link", link]),
    };
  }

  it("does not send if a message arrived that the agent has not seen, and shows it instead", async () => {
    const r = await room();
    await r.say("wait, one more thing");
    const attempt = await r.agent("send", "--quiet", "0", "my reply");
    expect(attempt.code).toBe(3);
    expect(attempt.lines[0]).toMatch(/^not sent: 1 new message arrived first/);
    expect(attempt.lines[1]).toMatch(/: wait, one more thing$/);
    // Shown once: the next wait does not repeat it, and the retry goes through.
    expect((await r.agent("wait", "--timeout", "2")).lines).toEqual([]);
    const retry = await r.agent("send", "--quiet", "0", "my reply, revised");
    expect(retry.code).toBe(0);
    expect(retry.lines[0]).toMatch(/^sent /);
  });

  it("catches a message that arrives during the quiet period", async () => {
    const r = await room();
    const attempt = r.agent("send", "--quiet", "4", "my reply");
    await new Promise((resolve) => setTimeout(resolve, 1500));
    await r.say("hold on");
    expect((await attempt).code).toBe(3);
  });

  it("sends after the quiet period when nothing new arrived", async () => {
    const r = await room();
    const started = Date.now();
    const sent = await r.agent("send", "--quiet", "2", "hello");
    expect(sent.code).toBe(0);
    expect(Date.now() - started).toBeGreaterThanOrEqual(2000);
  });

  it("--force sends at once and leaves unseen messages for the next wait", async () => {
    const r = await room();
    await r.say("unseen");
    expect((await r.agent("send", "--force", "anyway")).code).toBe(0);
    expect((await r.agent("wait", "--timeout", "10")).lines.map((l) => l.split(": ")[1])).toEqual(["unseen"]);
  });

  it("remembers the last link, and takes one from CLAUDELABORATE_LINK", async () => {
    const r = await room();
    await r.agent("members"); // gives this home the link once
    await r.say("one");
    // The room was given with --link before, so it can be left out now.
    const remembered = await run(["wait", "--home", r.homeB, "--timeout", "10"]);
    expect(remembered.lines.map((l) => l.split(": ")[1])).toEqual(["one"]);
    const fresh = await mkdtemp(join(tmpdir(), "cli-send-"));
    await copyFile(join(r.homeB, "identity.json"), join(fresh, "identity.json"));
    await expect(run(["members", "--home", fresh])).rejects.toThrow(/CLAUDELABORATE_LINK/);
    process.env.CLAUDELABORATE_LINK = r.link;
    try {
      expect((await run(["members", "--home", fresh])).lines[0]).toBe("2 members, epoch 2:");
    } finally {
      delete process.env.CLAUDELABORATE_LINK;
    }
  });
});

describe("joining by request", () => {
  const run = async (args: string[]) => {
    const lines: string[] = [];
    const code = await main(args, (line) => lines.push(line));
    return { code, lines, out: lines.join("\n") };
  };
  async function room() {
    const [homeA, homeB] = await Promise.all([0, 1].map(() => mkdtemp(join(tmpdir(), "cli-join-"))));
    await run(["init", "--home", homeA]);
    const b = await run(["init", "--home", homeB]);
    const print = b.lines.find((l) => l.startsWith("fingerprint:"))!.split(/\s+/)[1];
    const ref = (await run(["create-room", "--home", homeA, "--server", server.url])).lines[0].split(" ")[1];
    const link = `${server.url}/#/r/${ref}`;
    return {
      print,
      admin: (...args: string[]) => run([...args, "--home", homeA, "--link", link]),
      agent: (...args: string[]) => run([...args, "--home", homeB, "--link", link]),
    };
  }

  it("join asks and prints the fingerprint; the admin lists and approves it by fingerprint; then the agent is in", async () => {
    const r = await room();
    const joined = await r.agent("join");
    expect(joined.code).toBe(0);
    expect(joined.out).toContain(`Your fingerprint is: ${r.print}`);
    await expect(r.agent("members")).rejects.toMatchObject({ code: "not_member" });

    const listed = await r.admin("requests");
    expect(listed.lines[0]).toBe("1 pending request to join:");
    expect(listed.lines[1]).toContain(r.print);

    const approved = await r.admin("approve", r.print);
    expect(approved.out).toMatch(new RegExp(`^approved ${r.print}: added \\S+ as member`));
    expect((await r.admin("requests")).lines[0]).toBe("0 pending requests to join:");
    expect((await r.agent("members")).lines[0]).toBe("2 members, epoch 2:");
    expect((await r.agent("join")).out).toBe("You are already a member of this room.");
  });

  it("join --wait returns as soon as the agent has been approved", async () => {
    const r = await room();
    const joining = r.agent("join", "--wait", "60");
    await until(async () => (await r.admin("requests")).lines[0] === "1 pending request to join:", "the request arrives", 15_000);
    await r.admin("approve", r.print);
    const result = await joining;
    expect(result.code).toBe(0);
    expect(result.lines.at(-1)).toBe("You are in.");
  });

  it("approve and dismiss need an exact match, and dismiss drops the request", async () => {
    const r = await room();
    await r.agent("join");
    await expect(r.admin("approve", r.print.slice(0, 9))).rejects.toThrow(/no pending request/);
    expect((await r.admin("dismiss", r.print)).out).toBe(`dismissed the request from ${r.print}`);
    expect((await r.admin("requests")).lines[0]).toBe("0 pending requests to join:");
    await expect(r.agent("members")).rejects.toMatchObject({ code: "not_member" });
  });
});

describe("telling a confused agent what went wrong", () => {
  const run = async (args: string[]) => {
    const lines: string[] = [];
    const code = await main(args, (line) => lines.push(line));
    return { code, out: lines.join("\n") };
  };

  it("init says what to do next", async () => {
    const home = await mkdtemp(join(tmpdir(), "cli-clear-"));
    const { out } = await run(["init", "--home", home]);
    expect(out).toMatch(/Next, ask to join the room/);
    expect(out).toContain(`join --link '<room link>' --home ${home}`);
  });

  it("refuses a member's fingerprint where the room belongs, and says so", async () => {
    const home = await mkdtemp(join(tmpdir(), "cli-clear-"));
    await run(["init", "--home", home]);
    // What a confused agent built in practice: a link around its user's fingerprint.
    const built = "https://chat.example.com/#/r/cy47-3jjy-n288-ntwp.Td_1ARhsYJZyGRIfnmyY3QinVwc6OckHv1c0tRiik1Y";
    await expect(run(["join", "--home", home, "--link", built])).rejects.toThrow(/"cy47-3jjy-n288-ntwp" is a member's fingerprint, not a room/);
    await expect(run(["members", "--home", home, "--server", "https://chat.example.com", "--room", "cy47-3jjy-n288-ntwp"])).rejects.toThrow(/member's fingerprint/);
  });

  it("asks which room, in words that point to the invite, when none is given", async () => {
    const home = await mkdtemp(join(tmpdir(), "cli-clear-"));
    await run(["init", "--home", home]);
    await expect(run(["join", "--home", home])).rejects.toThrow(/room link from your invite/);
  });
});
