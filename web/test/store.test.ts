import "fake-indexeddb/auto";
import { IDBFactory } from "fake-indexeddb";
import { MemoryStore, type RoomStore } from "chat-client";
import { b64u, buildKeyBundle, computeKeyCommit, encryptBackup, generateIdentity, generateRoomKey, sign } from "chat-crypto";
import { beforeEach, describe, expect, it } from "vitest";
import { AppStore, cleanName, type StoredIdentity } from "../src/appstore.js";
import { type Db, openDatabase } from "../src/db.js";
import { createIdentity } from "../src/identity.js";
import { IdbRoomStore } from "../src/roomstore.js";
import { fromMembership, fromMessage, type TimelineItem } from "../src/timeline.js";

const ROOM_A = b64u(new Uint8Array(16).fill(1));
const ROOM_B = b64u(new Uint8Array(16).fill(2));

let db: Db;
beforeEach(async () => {
  db = await openDatabase(new IDBFactory());
});

async function sampleRoomKey(room: string, epoch: number) {
  return generateRoomKey(new Uint8Array(16).fill(room === ROOM_A ? 1 : 2), epoch);
}

describe("IdbRoomStore", () => {
  it("round-trips the pinned head and cursor, per room", async () => {
    const a = new IdbRoomStore(db, ROOM_A);
    const b = new IdbRoomStore(db, ROOM_B);
    expect(await a.getPinnedHead()).toBeNull();
    expect(await a.getCursor()).toBeNull();
    const hash = crypto.getRandomValues(new Uint8Array(32));
    await a.setPinnedHead({ seq: 3, hash });
    await a.setCursor({ seq: 9, lastMsgId: "abc" });
    expect(await a.getPinnedHead()).toEqual({ seq: 3, hash });
    expect(await a.getCursor()).toEqual({ seq: 9, lastMsgId: "abc" });
    expect(await b.getPinnedHead()).toBeNull();
    // A fresh store object over the same database sees the same state (a reload).
    expect(await new IdbRoomStore(db, ROOM_A).getPinnedHead()).toEqual({ seq: 3, hash });
  });

  it("stores room keys as non-extractable CryptoKeys and never their raw bytes", async () => {
    const store = new IdbRoomStore(db, ROOM_A);
    const key = await sampleRoomKey(ROOM_A, 1);
    expect(key.raw).not.toBeNull();
    await store.putRoomKey(key);
    await store.putRoomKey(await sampleRoomKey(ROOM_A, 2));
    await new IdbRoomStore(db, ROOM_B).putRoomKey(await sampleRoomKey(ROOM_B, 1));

    const keys = await new IdbRoomStore(db, ROOM_A).getRoomKeys();
    expect(keys.map((k) => k.epoch).sort()).toEqual([1, 2]);
    for (const k of keys) {
      expect(k.raw).toBeNull();
      expect(k.key).toBeInstanceOf(CryptoKey);
      expect(k.key.extractable).toBe(false);
    }
    // The stored key still works: it derives the same commit as the original.
    const loaded = keys.find((k) => k.epoch === 1)!;
    expect(b64u(loaded.commit)).toBe(b64u(key.commit));
    expect(b64u(await computeKeyCommit(key.raw!, key.roomId, 1))).toBe(b64u(loaded.commit));

    // Nothing in the raw database rows is a 32-byte copy of the key.
    const rows = await db.getAll<{ key: { raw: unknown } }>("roomKeys");
    for (const row of rows) expect(row.key.raw).toBeNull();
  });

  it("keeps one bundle per identity, replacing older ones", async () => {
    const store = new IdbRoomStore(db, ROOM_A);
    const { identity } = await generateIdentity();
    const first = await buildKeyBundle(identity, 1000);
    const second = await buildKeyBundle(identity, 2000);
    await store.putBundle(first);
    await store.putBundle(second);
    const bundles = await store.getBundles();
    expect(bundles).toHaveLength(1);
    expect(b64u(bundles[0])).toBe(b64u(second));
    expect(await new IdbRoomStore(db, ROOM_B).getBundles()).toEqual([]);
  });

  it("tracks seen message IDs per room", async () => {
    const a = new IdbRoomStore(db, ROOM_A);
    expect(await a.hasSeen("m1")).toBe(false);
    await a.markSeen("m1");
    expect(await a.hasSeen("m1")).toBe(true);
    expect(await new IdbRoomStore(db, ROOM_B).hasSeen("m1")).toBe(false);
  });

  it("behaves like MemoryStore for a sequence of operations", async () => {
    const run = async (store: RoomStore) => {
      const out: unknown[] = [];
      await store.setPinnedHead({ seq: 0, hash: new Uint8Array(32).fill(7) });
      await store.setPinnedHead({ seq: 1, hash: new Uint8Array(32).fill(8) });
      await store.markSeen("x");
      await store.setCursor({ seq: 4, lastMsgId: "x" });
      out.push(await store.getPinnedHead(), await store.getCursor(), await store.hasSeen("x"), await store.hasSeen("y"));
      return out;
    };
    expect(await run(new IdbRoomStore(db, ROOM_A))).toEqual(await run(new MemoryStore()));
  });
});

describe("AppStore", () => {
  it("stores the identity with non-extractable keys that still sign after a reload", async () => {
    const app = new AppStore(db);
    const stored = await createIdentity("correct horse battery", { iterations: 100_000 });
    await app.setIdentity(stored);
    const loaded = (await new AppStore(db).getIdentity())!;
    expect(loaded.identity.id).toBe(stored.identity.id);
    expect(loaded.identity.signingKey.extractable).toBe(false);
    expect(loaded.identity.x25519.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("pkcs8", loaded.identity.signingKey)).rejects.toThrow();
    const sig = await sign(loaded.identity, new Uint8Array([1, 2, 3]));
    expect(sig).toHaveLength(64);
    expect(loaded.backup).toBeInstanceOf(Uint8Array);
    expect(loaded.bundle).toHaveLength(138);
  });

  it("never stores private key bytes in the clear", async () => {
    // Generate, keep a copy of the secret for comparison, then look for it in every stored row.
    const { identity, secret } = await generateIdentity();
    const seed = secret.ed25519Seed.slice();
    const x = secret.x25519[0].slice();
    const app = new AppStore(db);
    const bundle = await buildKeyBundle(identity);
    const backup = await encryptBackup(secret, "a long passphrase", { iterations: 100_000 });
    await app.setIdentity({ identity, bundle, backup, createdAt: 1, origin: "generated" });
    const rows = await db.getAll<StoredIdentity>("identity");
    const haystack: Uint8Array[] = [];
    const walk = (value: unknown) => {
      if (value instanceof Uint8Array) haystack.push(value);
      else if (value && typeof value === "object" && !(value instanceof CryptoKey)) Object.values(value).forEach(walk);
    };
    walk(rows);
    const contains = (big: Uint8Array, small: Uint8Array) => {
      outer: for (let i = 0; i + small.length <= big.length; i++) {
        for (let j = 0; j < small.length; j++) if (big[i + j] !== small[j]) continue outer;
        return true;
      }
      return false;
    };
    expect(haystack.length).toBeGreaterThan(0);
    for (const bytes of haystack) {
      expect(contains(bytes, seed)).toBe(false);
      expect(contains(bytes, x)).toBe(false);
    }
  });

  it("clears room state when the identity is replaced by a different one, not when re-stored", async () => {
    const app = new AppStore(db);
    const first = await createIdentity(null);
    await app.setIdentity(first);
    await app.putRoom({ room: ROOM_A, label: "a", addedAt: 1, status: "member", lastOpenedAt: 1 });
    await app.roomStore(ROOM_A).markSeen("m");
    await app.setNickname("someone", "Alice");

    await app.setIdentity({ ...first, backup: null });
    expect(await app.getRooms()).toHaveLength(1);

    await app.setIdentity(await createIdentity(null));
    expect(await app.getRooms()).toHaveLength(0);
    expect(await app.roomStore(ROOM_A).hasSeen("m")).toBe(false);
    expect((await app.getNicknames()).get("someone")).toBe("Alice");
  });

  it("keeps nicknames local and cleaned; an empty name removes one", async () => {
    const app = new AppStore(db);
    await app.setNickname("id1", "  Alice‮  Smith\n");
    expect((await app.getNicknames()).get("id1")).toBe("Alice Smith");
    await app.setNickname("id1", "   ");
    expect((await app.getNicknames()).has("id1")).toBe(false);
    expect(cleanName("x".repeat(100), 64)).toHaveLength(64);
  });

  it("lists rooms newest first, updates and forgets them with all their state", async () => {
    const app = new AppStore(db);
    await app.putRoom({ room: ROOM_A, label: "A", addedAt: 1, status: "pending", lastOpenedAt: 1 });
    await app.putRoom({ room: ROOM_B, label: "B", addedAt: 2, status: "member", lastOpenedAt: 2 });
    expect((await app.getRooms()).map((r) => r.label)).toEqual(["B", "A"]);
    await app.updateRoom(ROOM_A, { status: "member", lastOpenedAt: 3 });
    expect((await app.getRooms())[0]).toMatchObject({ room: ROOM_A, status: "member" });

    const store = app.roomStore(ROOM_A);
    await store.setPinnedHead({ seq: 1, hash: new Uint8Array(32) });
    await store.setCursor({ seq: 1, lastMsgId: null });
    await store.markSeen("m");
    await store.putRoomKey(await sampleRoomKey(ROOM_A, 1));
    await app.putTimelineItem({ room: ROOM_A, key: "l:0", type: "membership", epoch: 1, rank: 0, seq: 0, recordedAt: 1, op: "GENESIS", signer: "s", subject: "s", role: 2 });
    await app.roomStore(ROOM_B).markSeen("m");

    await app.forgetRoom(ROOM_A);
    expect(await app.getRoom(ROOM_A)).toBeUndefined();
    expect(await store.getPinnedHead()).toBeNull();
    expect(await store.getCursor()).toBeNull();
    expect(await store.hasSeen("m")).toBe(false);
    expect(await store.getRoomKeys()).toEqual([]);
    expect(await app.getTimeline(ROOM_A)).toEqual([]);
    expect(await app.roomStore(ROOM_B).hasSeen("m")).toBe(true);
  });

  it("persists timeline items per room and replaces by key", async () => {
    const app = new AppStore(db);
    const { identity } = await generateIdentity();
    const message = fromMessage(ROOM_A, {
      id: "mid",
      seq: 5,
      serverTime: 10,
      sentAt: 9,
      epoch: 1,
      sender: identity.id,
      own: false,
      kind: 1,
      supported: true,
      text: "<img src=x onerror=alert(1)>",
      body: new Uint8Array(28),
      parent: null,
      parentMissing: false,
      history: false,
    });
    await app.putTimelineItem(message);
    await app.putTimelineItem({ ...message, text: "edited" } as TimelineItem);
    await app.putTimelineItem({ ...message, room: ROOM_B } as TimelineItem);
    const items = await app.getTimeline(ROOM_A);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ type: "message", text: "edited" });
    const membership = fromMembership(ROOM_A, {
      seq: 0,
      op: "GENESIS",
      signer: identity.id,
      subject: identity.id,
      role: 2,
      epoch: 1,
      rekeyPending: false,
      members: new Map(),
      history: true,
    });
    await app.putTimelineItem(membership);
    expect(await app.getTimeline(ROOM_A)).toHaveLength(2);
  });

  it("wipes everything", async () => {
    const app = new AppStore(db);
    await app.setIdentity(await createIdentity(null));
    await app.putRoom({ room: ROOM_A, label: "", addedAt: 1, status: "member", lastOpenedAt: 1 });
    await app.setNickname("x", "y");
    await app.wipe();
    expect(await app.getIdentity()).toBeUndefined();
    expect(await app.getRooms()).toEqual([]);
    expect((await app.getNicknames()).size).toBe(0);
  });
});
