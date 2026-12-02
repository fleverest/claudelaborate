/**
 * The room reference `<room id>.<genesis hash>` pins the room's first log
 * entry. Without it, a client joining for the first time has nothing to check
 * a log against, and a dishonest server can present a room of its own making
 * under the same ID.
 */
import { b64u, emptyLog, fromB64u, Kind, Op, prepareEntry, sealMessage, verifyKeyBundle } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { formatRoomRef, MemoryStore, parseRoomRef, RoomSession, type SessionOptions } from "../../src/index.js";
import { fakeServer, type RoomDump } from "./adversary.js";
import { client, person, type Person, roomWith, SERVER } from "./harness.js";

/**
 * What a dishonest server can build by itself for `roomId`: a log whose
 * creator is a key the server controls, with `victim` "added" and a room key
 * the server chose, plus a message under that key.
 */
async function fabricatedRoom(roomId: string, victim: Person): Promise<RoomDump> {
  const server = await person("server");
  const bundles = new Map<string, Awaited<ReturnType<typeof verifyKeyBundle>>>();
  for (const p of [server, victim]) {
    bundles.set(p.identity.id, await verifyKeyBundle(p.bundle, { expected: p.identity.ed25519Pub }));
  }
  const bundleFor = (pub: Uint8Array) => bundles.get(b64u(pub));

  const genesis = await prepareEntry(emptyLog(fromB64u(roomId)), server.identity, { op: Op.GENESIS, bundleFor });
  const add = await prepareEntry(genesis.state, server.identity, {
    op: Op.ADD,
    subject: victim.identity.ed25519Pub,
    role: 1,
    bundleFor,
  });
  const bait = await sealMessage({
    identity: server.identity,
    roomKey: add.roomKey!,
    kind: Kind.TEXT,
    body: new TextEncoder().encode("welcome, say anything"),
    parent: new Uint8Array(16),
    logHead: add.state.headHash,
  });
  const recipient = (wrap: Uint8Array) => wrap.slice(0, 32);
  const epochOf = (wrap: Uint8Array) => new DataView(wrap.buffer, wrap.byteOffset).getUint32(32);
  return {
    log: [
      { seq: 0, entry: genesis.entry },
      { seq: 1, entry: add.entry },
    ],
    wraps: [
      ...genesis.wraps.map((wrap) => ({ logSeq: 0, recipient: recipient(wrap), keyEpoch: epochOf(wrap), wrap })),
      ...add.wraps.map((wrap) => ({ logSeq: 1, recipient: recipient(wrap), keyEpoch: epochOf(wrap), wrap })),
    ],
    bundles: new Map([...bundles].map(([id, bundle]) => [id, bundle.bytes])),
    messages: [{ seq: 1, at: Date.now(), env: bait.envelope }],
  };
}

function joinVia(dump: RoomDump, who: Person, roomId: string, extra: Partial<SessionOptions> = {}) {
  const session = new RoomSession({
    serverUrl: SERVER,
    roomId,
    identity: who.identity,
    bundle: who.bundle,
    store: new MemoryStore(),
    socketFactory: fakeServer(dump).factory,
    reconnect: false,
    pingIntervalMs: 0,
    ...extra,
  });
  const texts: (string | null)[] = [];
  session.on("message", (message) => texts.push(message.text));
  return { session, texts };
}

describe("room references", () => {
  it("round-trip, and refuse anything that is not canonical", () => {
    const roomId = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const hash = b64u(crypto.getRandomValues(new Uint8Array(32)));
    expect(parseRoomRef(formatRoomRef(roomId, hash))).toEqual({ roomId, genesisHash: hash });
    expect(parseRoomRef(roomId)).toEqual({ roomId, genesisHash: null });
    expect(formatRoomRef(roomId, null)).toBe(roomId);
    for (const bad of ["", "abc", `${roomId}.`, `${roomId}.abc`, `${roomId}.${hash}.x`, `${hash}.${hash}`, `${roomId}!`]) {
      expect(() => parseRoomRef(bad), bad).toThrow();
    }
  });

  it("a session exposes the verified genesis hash, the same for every member", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin, others } = await roomWith(alice, [bob]);
    expect(admin.session.genesisHash).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(others[0].session.genesisHash).toBe(admin.session.genesisHash);
  });

  it("joining with the right reference works; with the wrong one it is refused", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin } = await roomWith(alice, [bob]);
    await admin.session.sendText("hello");

    const good = client(bob, formatRoomRef(roomId, admin.session.genesisHash));
    await good.session.connect();
    expect(good.session.state).toBe("ready");

    const wrong = client(bob, formatRoomRef(roomId, b64u(crypto.getRandomValues(new Uint8Array(32)))));
    await expect(wrong.session.connect()).rejects.toMatchObject({ code: "log_fork" });
    expect(wrong.session.state).toBe("failed");
    expect(wrong.messages).toEqual([]);
    expect(wrong.session.availableEpochs).toEqual([]);
  });

  it("a first join needs the genesis hash; a later connect with stored state does not", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin } = await roomWith(alice, [bob]);

    const bare = client(bob, roomId, { allowUnpinnedJoin: false });
    await expect(bare.session.connect()).rejects.toMatchObject({ code: "genesis_required" });
    expect(bare.tap.sockets).toEqual([]); // refused before any socket was opened

    const first = client(bob, formatRoomRef(roomId, admin.session.genesisHash), { allowUnpinnedJoin: false });
    await first.session.connect();
    first.session.close();
    // The same device later: the pinned head stands in for the hash.
    const later = client(bob, roomId, { allowUnpinnedJoin: false, store: first.store });
    await later.session.connect();
    expect(later.session.state).toBe("ready");
  });

  it("a genesisHash option that disagrees with the reference is refused up front", async () => {
    const alice = await person("alice");
    const roomId = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const hash = () => b64u(crypto.getRandomValues(new Uint8Array(32)));
    expect(() => client(alice, formatRoomRef(roomId, hash()), { genesisHash: hash() })).toThrow();
  });
});

describe("a server that fabricates a room under a real room's ID", () => {
  it("is believed by a first-time joiner who has only the room ID, which is why a bare ID is refused by default", async () => {
    // The fabricated log is internally consistent, so a client with no anchor
    // accepts it and would go on to encrypt to a key the server chose. Only the
    // explicit, unsafe opt-out lets a session try.
    const [alice, victim] = await Promise.all([person("alice"), person("victim")]);
    const { roomId } = await roomWith(alice, [victim]);
    const dump = await fabricatedRoom(roomId, victim);
    const refused = joinVia(dump, victim, roomId);
    await expect(refused.session.connect()).rejects.toMatchObject({ code: "genesis_required" });
    expect(refused.session.state).toBe("failed");
    expect(refused.texts).toEqual([]);

    const { session, texts } = joinVia(dump, victim, roomId, { allowUnpinnedJoin: true });
    await session.connect();
    expect(texts).toEqual(["welcome, say anything"]);
    expect(session.members.has(alice.identity.id)).toBe(false);
  });

  it("is refused by a joiner whose reference names the real room's genesis", async () => {
    const [alice, victim] = await Promise.all([person("alice"), person("victim")]);
    const { roomId, admin } = await roomWith(alice, [victim]);
    const ref = formatRoomRef(roomId, admin.session.genesisHash);

    const { session, texts } = joinVia(await fabricatedRoom(roomId, victim), victim, ref);
    await expect(session.connect()).rejects.toMatchObject({ code: "log_fork" });
    expect(session.state).toBe("failed");
    expect(texts).toEqual([]);
    expect(session.availableEpochs).toEqual([]); // no key from the fabricated room was kept
    await expect(session.sendText("secret")).rejects.toBeDefined();
  });
});
