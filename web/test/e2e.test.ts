/**
 * End-to-end run of the app's non-DOM layer against a real server: two
 * "browsers" (separate fake IndexedDBs) with the IndexedDB RoomStore and the
 * RoomController the page uses. Skipped unless WEB_E2E_SERVER is set, e.g.
 *
 *   npx wrangler dev --port 8791 --var ROOM_CREATORS:* &
 *   WEB_E2E_SERVER=http://127.0.0.1:8791 npm test -w web
 */
import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { newRoomId } from "chat-client";
import { describe, expect, it } from "vitest";
import { AppStore, type StoredIdentity } from "../src/appstore.js";
import { RoomController } from "../src/controller.js";
import { openDatabase } from "../src/db.js";
import { createIdentity, importBackup } from "../src/identity.js";
import { describeBundle } from "../src/names.js";
import { b64u, generateRoomKey, sealMessage } from "chat-crypto";
import { RoomSession } from "chat-client";
import { execFile } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const CLI = new URL("../../packages/chat-agent/dist/cli.js", import.meta.url).pathname;
async function agentCli(home: string, ...args: string[]): Promise<string> {
  const { stdout } = await promisify(execFile)(process.execPath, [CLI, ...args, "--home", home], { env: { ...process.env, CLAUDELABORATE_PASSPHRASE: "" } });
  return stdout;
}

const SERVER = process.env.WEB_E2E_SERVER;

async function browser(): Promise<AppStore> {
  return new AppStore(await openDatabase(new IDBFactory()));
}

function until(controller: RoomController, predicate: () => boolean, ms = 20_000): Promise<void> {
  return new Promise((resolve, reject) => {
    if (predicate()) return resolve();
    const timer = setTimeout(() => (off(), reject(new Error(`timed out in phase ${controller.phase} ${JSON.stringify(controller.error)}`))), ms);
    const off = controller.onChange(() => {
      if (predicate()) {
        clearTimeout(timer);
        off();
        resolve();
      }
    });
  });
}

function open(app: AppStore, stored: StoredIdentity, room: string, create = false, genesis: string | null = null): RoomController {
  return new RoomController({ app, stored, room, serverUrl: SERVER!, create, genesis, pollMs: 300, locks: null });
}

const texts = (c: RoomController) =>
  c.timeline
    .filter((i) => i.type === "message")
    .sort((a, b) => a.seq - b.seq)
    .map((i) => (i.type === "message" ? i.text : null));

describe.skipIf(!SERVER)("against a live server", () => {
  it("create, join by link, add by pasted key, chat, reload, restore from backup", async () => {
    const room = newRoomId();
    const aliceApp = await browser();
    const alice = await createIdentity("alice passphrase", { iterations: 100_000 });
    await aliceApp.setIdentity(alice);
    await aliceApp.putRoom({ room, label: "", addedAt: 1, status: "creating", lastOpenedAt: 1 });

    const a = open(aliceApp, alice, room, true);
    await a.open();
    expect(a.phase).toBe("ready");
    expect(a.isAdmin).toBe(true);
    expect((await aliceApp.getRoom(room))?.status).toBe("member");

    // Bob opens the link: not a member, so he waits.
    const bobApp = await browser();
    const bob = await createIdentity("bob passphrase!", { iterations: 100_000 });
    await bobApp.setIdentity(bob);
    await bobApp.putRoom({ room, label: "", addedAt: 1, status: "pending", lastOpenedAt: 1 });
    const b = open(bobApp, bob, room, false, a.genesis); // the link carries the room's fingerprint
    await b.open();
    expect(b.phase).toBe("waiting");
    expect(b.waitingReason).toBe("not_member");

    // Alice pastes Bob's key, sees the fingerprint, confirms.
    const info = await describeBundle(b64u(bob.bundle));
    expect(info.id).toBe(bob.identity.id);
    await a.addMember(info.bytes, info.id, 1);
    expect(a.members.has(bob.identity.id)).toBe(true);

    // Bob gets in by himself on the next poll.
    await until(b, () => b.phase === "ready");
    expect(b.justJoined).toBe(true);
    expect(b.addedBy).toBe(alice.identity.id);
    expect((await bobApp.getRoom(room))?.status).toBe("member");

    await a.sendText("hello bob");
    await until(b, () => texts(b).includes("hello bob"));
    await b.sendText("hi alice <b>not html</b>");
    await until(a, () => texts(a).includes("hi alice <b>not html</b>"));
    expect(b.timeline.some((i) => i.type === "membership" && i.op === "ADD")).toBe(true);

    // A member sends an unknown kind, and a message sealed under a key that is not the room key.
    const raw = new RoomSession({ serverUrl: SERVER!, roomId: room, genesisHash: a.genesis!, identity: alice.identity, reconnect: false });
    await raw.connect();
    await raw.sendPayload(0x7f, new Uint8Array([1, 2, 3]));
    const fake = await generateRoomKey(raw.roomId, raw.epoch);
    const forged = await sealMessage({ identity: alice.identity, roomKey: fake, kind: 1, body: new TextEncoder().encode("forged"), parent: new Uint8Array(16), logHead: raw.logState.headHash });
    await (raw as any).request({ t: "send", env: b64u(forged.envelope) }, async (frame: unknown) => frame);
    raw.close();
    await until(b, () => b.timeline.some((i) => i.type === "message" && !i.supported) && b.timeline.some((i) => i.type === "rejected"));
    const unknown = b.timeline.find((i) => i.type === "message" && !i.supported)!;
    expect(unknown).toMatchObject({ kind: 0x7f, text: null, bodyLength: 3 });
    const rejected = b.timeline.find((i) => i.type === "rejected")!;
    expect(rejected).toMatchObject({ code: "decrypt_failed", claimedSender: alice.identity.id });
    expect(texts(b)).not.toContain("forged");

    await b.flush();
    b.close();

    // Bob "reloads": history comes from IndexedDB, the session resumes from its cursor.
    const b2 = open(bobApp, bob, room);
    await b2.open();
    expect(b2.phase).toBe("ready");
    expect(texts(b2)).toEqual(["hello bob", "hi alice <b>not html</b>", null]);
    expect(b2.timeline.some((i) => i.type === "rejected" && i.code === "decrypt_failed")).toBe(true);
    await a.sendText("after reload");
    await until(b2, () => texts(b2).includes("after reload"));
    // No duplicate items after replaying the log.
    expect(b2.timeline.filter((i) => i.type === "membership").length).toBe(2);
    b2.close();

    // Bob restores his backup in a new browser: same identity, rejoins without being re-added.
    const newApp = await browser();
    const restored = await importBackup(bob.backup!, "bob passphrase!");
    await newApp.setIdentity(restored);
    const b3 = open(newApp, restored, room, false, a.genesis);
    await b3.open();
    expect(b3.phase).toBe("ready");
    // Every message from epochs he was a member of is readable again (wraps are re-sent).
    expect(texts(b3)).toEqual(["hello bob", "hi alice <b>not html</b>", null, "after reload"]);
    expect(b3.timeline.some((i) => i.type === "rejected" && i.code === "decrypt_failed")).toBe(true);
    b3.close();
    a.close();
  });

  it("talks with a chat-agent CLI participant in both directions", async () => {
    const home = await mkdtemp(join(tmpdir(), "web-e2e-agent-"));
    const init = await agentCli(home, "init");
    const bundle = /bundle:\s+(\S+)/.exec(init)![1];

    const room = newRoomId();
    const app = await browser();
    const me = await createIdentity(null);
    await app.setIdentity(me);
    const c = open(app, me, room, true);
    await c.open();
    const info = await describeBundle(bundle);
    await c.addMember(info.bytes, info.id, 1);
    await c.sendText("hello agent");

    await agentCli(home, "send", "--force", "hello browser", "--server", SERVER!, "--room", `${room}.${c.genesis}`);
    await until(c, () => texts(c).includes("hello browser"));
    const fromAgent = c.timeline.find((i) => i.type === "message" && i.text === "hello browser");
    expect(fromAgent && fromAgent.type === "message" && fromAgent.sender).toBe(info.id);
    c.close();
  });

  it("asks to join; the admin sees the request with its fingerprint and approves it; the asker gets in", async () => {
    const room = newRoomId();
    const aliceApp = await browser();
    const alice = await createIdentity(null);
    await aliceApp.setIdentity(alice);
    await aliceApp.putRoom({ room, label: "", addedAt: 1, status: "creating", lastOpenedAt: 1 });
    const a = open(aliceApp, alice, room, true);
    await a.open();

    const carolApp = await browser();
    const carol = await createIdentity(null);
    await carolApp.setIdentity(carol);
    await carolApp.putRoom({ room, label: "", addedAt: 1, status: "pending", lastOpenedAt: 1 });
    const c = open(carolApp, carol, room, false, a.genesis);
    await c.open();
    expect(c.phase).toBe("waiting");

    const print = await c.requestToJoin();
    expect(c.requested?.fingerprint).toBe(print);
    // Alice's room is told live.
    await until(a, () => a.joinRequests.length === 1);
    expect(a.joinRequests[0]).toMatchObject({ id: carol.identity.id, fingerprint: print });

    await a.approveRequest(a.joinRequests[0], 1);
    expect(a.joinRequests).toEqual([]);
    await until(c, () => c.phase === "ready");
    expect(c.requested).toBeNull();
    await a.sendText("welcome");
    await until(c, () => texts(c).includes("welcome"));
    a.close();
    c.close();
  });

    it("an admin removes a member, who is told; chats can be deleted, leaving the room or not", async () => {
    const room = newRoomId();
    const aliceApp = await browser();
    const alice = await createIdentity(null);
    await aliceApp.setIdentity(alice);
    await aliceApp.putRoom({ room, label: "", addedAt: 1, status: "creating", lastOpenedAt: 1 });
    const a = open(aliceApp, alice, room, true);
    await a.open();

    const people = [];
    for (const name of ["bob", "carol"]) {
      const app = await browser();
      const stored = await createIdentity(null);
      await app.setIdentity(stored);
      await app.putRoom({ room, label: name, addedAt: 1, status: "pending", lastOpenedAt: 1 });
      await a.addMember(stored.bundle, stored.identity.id, 1);
      const c = open(app, stored, room, false, a.genesis);
      await c.open();
      await until(c, () => c.phase === "ready");
      people.push({ app, stored, c });
    }
    const [bob, carol] = people;

    // Remove carol: she is told, and cannot read what is said next.
    await a.removeMember(carol.stored.identity.id);
    expect(a.members.has(carol.stored.identity.id)).toBe(false);
    await until(carol.c, () => carol.c.phase === "removed");
    await a.sendText("after carol left");
    await until(bob.c, () => texts(bob.c).includes("after carol left"));
    expect(texts(carol.c)).not.toContain("after carol left");

    // Carol deletes the chat from her device (she is no longer a member, so nothing to leave).
    await carol.c.deleteChat({ leave: false });
    expect(await carol.app.getRoom(room)).toBeUndefined();
    expect(await carol.app.getTimeline(room)).toEqual([]);

    // Alice is the only admin, and bob is still there: she cannot leave.
    await expect(a.deleteChat({ leave: true })).rejects.toMatchObject({ code: "last_admin" });
    expect(await aliceApp.getRoom(room)).toBeDefined();

    // Bob leaves and deletes: he is no longer a member, and the chat is gone from his device.
    await bob.c.deleteChat({ leave: true });
    expect(await bob.app.getRoom(room)).toBeUndefined();
    const a2 = open(aliceApp, alice, room, false, a.genesis);
    await a2.open();
    expect(a2.members.has(bob.stored.identity.id)).toBe(false);
    a2.close();
  });

    it("waits with reason no_room for a room that does not exist, and never creates it", async () => {
    const app = await browser();
    const me = await createIdentity(null);
    await app.setIdentity(me);
    const c = open(app, me, newRoomId(), false, b64u(crypto.getRandomValues(new Uint8Array(32))));
    await c.open();
    expect(c.phase).toBe("waiting");
    expect(c.waitingReason).toBe("no_room");
    c.close();
  });
});
