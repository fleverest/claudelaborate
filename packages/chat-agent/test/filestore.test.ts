import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { b64u, buildKeyBundle, generateIdentity, generateRoomKey } from "chat-crypto";
import { newRoomId } from "chat-client";
import { describe, expect, it } from "vitest";
import { createKeyFile, FileStore } from "../src/index.js";

describe("FileStore", () => {
  it("persists pinned head, cursor, replay guard, bundles and room keys across instances", async () => {
    const dir = await mkdtemp(join(tmpdir(), "agent-state-"));
    const me = await createKeyFile(join(dir, "identity.json"));
    const roomId = newRoomId();
    const store = new FileStore(join(dir, "state"), roomId, me.stateKey);

    expect(await store.getPinnedHead()).toBeNull();
    const hash = crypto.getRandomValues(new Uint8Array(32));
    await store.setPinnedHead({ seq: 4, hash });
    await store.setCursor({ seq: 17, lastMsgId: "abc" });
    await store.markSeen("m1");
    await store.markSeen("m2");
    const { identity } = await generateIdentity();
    const bundle = await buildKeyBundle(identity);
    await store.putBundle(bundle);
    await store.putBundle(bundle);
    const key2 = await generateRoomKey(Buffer.from(roomId, "base64url"), 2);
    const key3 = await generateRoomKey(Buffer.from(roomId, "base64url"), 3);
    await store.putRoomKey(key2);
    await store.putRoomKey(key3);

    const file = await readFile(store.path, "utf8");
    expect((await stat(store.path)).mode & 0o777).toBe(0o600);
    // Room keys are not in the file in clear.
    expect(file).not.toContain(b64u(key2.raw!));
    expect(file).not.toContain(b64u(key3.raw!));

    const again = new FileStore(join(dir, "state"), roomId, me.stateKey);
    expect(await again.getPinnedHead()).toEqual({ seq: 4, hash });
    expect(await again.getCursor()).toEqual({ seq: 17, lastMsgId: "abc" });
    expect(await again.hasSeen("m1")).toBe(true);
    expect(await again.hasSeen("m3")).toBe(false);
    expect(await again.getBundles()).toEqual([bundle]);
    const keys = (await again.getRoomKeys()).sort((a, b) => a.epoch - b.epoch);
    expect(keys.map((k) => k.epoch)).toEqual([2, 3]);
    expect(keys[0].commit).toEqual(key2.commit);
    expect(keys[0].raw).toEqual(key2.raw);

    // Under another identity's state key the room keys do not open (and are dropped, not trusted).
    const other = await createKeyFile(join(dir, "other.json"));
    expect(await new FileStore(join(dir, "state"), roomId, other.stateKey).getRoomKeys()).toEqual([]);
  });

  it("keeps every epoch key when two stores (two processes) write the same room file", async () => {
    // E.g. `listen` running while `send` or `remove` runs for the same identity and room.
    const dir = await mkdtemp(join(tmpdir(), "agent-state-"));
    const me = await createKeyFile(join(dir, "identity.json"));
    const roomId = newRoomId();
    const room = Buffer.from(roomId, "base64url");
    const first = new FileStore(join(dir, "state"), roomId, me.stateKey);
    await first.putRoomKey(await generateRoomKey(room, 1));
    // The second process loads now, before the first learns more keys.
    const second = new FileStore(join(dir, "state"), roomId, me.stateKey);
    expect((await second.getRoomKeys()).map((k) => k.epoch)).toEqual([1]);
    const key2 = await generateRoomKey(room, 2);
    await first.putRoomKey(key2);
    await first.markSeen("from-first");
    await first.setPinnedHead({ seq: 5, hash: new Uint8Array(32).fill(5) });
    // The second process writes afterwards, from its older in-memory state.
    await second.putRoomKey(await generateRoomKey(room, 3));
    await second.markSeen("from-second");

    const reopened = new FileStore(join(dir, "state"), roomId, me.stateKey);
    const keys = (await reopened.getRoomKeys()).sort((a, b) => a.epoch - b.epoch);
    expect(keys.map((k) => k.epoch)).toEqual([1, 2, 3]);
    expect(keys[1].raw).toEqual(key2.raw);
    expect(await reopened.hasSeen("from-first")).toBe(true);
    expect(await reopened.hasSeen("from-second")).toBe(true);
    expect((await reopened.getPinnedHead())?.seq).toBe(5);
  });

  it("refuses keys without raw bytes", async () => {
    const dir = await mkdtemp(join(tmpdir(), "agent-state-"));
    const me = await createKeyFile(join(dir, "identity.json"));
    const roomId = newRoomId();
    const store = new FileStore(dir, roomId, me.stateKey);
    const key = await generateRoomKey(Buffer.from(roomId, "base64url"), 1);
    await expect(store.putRoomKey({ ...key, raw: null })).rejects.toThrow(TypeError);
  });
});
