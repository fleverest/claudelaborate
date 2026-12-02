/**
 * Member removal end to end (SPEC §6.2, §4.4, §11): REMOVE rotates the key in
 * the same log entry and wraps it only for the members who remain, taken from
 * the remover's verified log. A removed member must not be able to read what
 * is sent afterwards, even with a dishonest server's full cooperation.
 */
import {
  b64u,
  buildEntry,
  computeKeyCommit,
  type CryptoError,
  fromB64u,
  Op,
  openMessage,
  parseEntry,
  parseWrapRecord,
  peekEnvelope,
  Role,
  type RoomKey,
  unwrapRoomKey,
} from "chat-crypto";
import { describe, expect, it } from "vitest";
import { MemoryStore } from "../../src/index.js";
import { bruteForce, dumpRoom, fakeServer, keysInDump, type RoomDump, type SecretPerson, secretPerson } from "./adversary";
import { client, type Client, type Frame, roomWith, settle, texts, type TapSocket, until } from "./harness";

const idOf = (p: SecretPerson) => p.identity.id;
const recipientsOf = (wraps: string[]) => wraps.map((w) => b64u(parseWrapRecord(fromB64u(w)).recipient)).sort();
const envEpoch = (frame: Frame) => peekEnvelope(fromB64u(frame.env)).epoch;
const rawKeys = (store: MemoryStore) => store.getRoomKeys().map((k) => ({ epoch: k.epoch, raw: k.raw! }));
const sha256 = async (bytes: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

/** A fresh store holding only the room keys of `from`: a restarted device re-reading the whole history. */
function keysOnly(from: MemoryStore): MemoryStore {
  const store = new MemoryStore();
  for (const key of from.getRoomKeys()) store.putRoomKey(key);
  return store;
}

/** Records every frame a client sends. */
function recordOutbound(c: Client): Frame[] {
  const out: Frame[] = [];
  const previous = c.tap.outbound;
  c.tap.outbound = (frame, socket) => {
    out.push(frame);
    return previous ? previous(frame, socket) : frame;
  };
  return out;
}

/** Holds the first outgoing frame of type `t` until `release()` is called. */
function holdFirst(c: Client, t: string) {
  let held: { frame: Frame; socket: TapSocket } | null = null;
  const all: Frame[] = [];
  c.tap.outbound = (frame, socket) => {
    if (frame.t === t) all.push(frame);
    if (frame.t === t && !held) {
      held = { frame, socket };
      return null;
    }
    return frame;
  };
  return {
    all,
    held: () => held,
    release: () => held!.socket.ws.send(JSON.stringify(held!.frame)),
  };
}

/**
 * alice (admin), bob and carol at epoch 3; each sends one message; alice
 * removes bob (epoch 4); alice and carol each send one message.
 */
async function removalScenario() {
  const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
  const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
  expect(a.session.epoch).toBe(3);
  const pre = [await a.session.sendText("pre: alice"), await b.session.sendText("pre: bob"), await c.session.sendText("pre: carol")];
  await until(() => a.messages.length === 3 && b.messages.length === 3 && c.messages.length === 3, "everyone has the pre-removal messages");
  const bobHeld = rawKeys(b.store);
  expect(bobHeld.map((k) => k.epoch).sort()).toEqual([2, 3]);

  const appends = recordOutbound(a);
  const removed = await a.session.removeMember(bob.identity.id);
  await until(() => b.session.state === "removed", "bob's session sees the removal");
  await until(() => c.session.epoch === 4, "carol at epoch 4");

  const post = [await a.session.sendText("post: alice"), await c.session.sendText("post: carol")];
  await until(() => c.messages.some((m) => m.id === post[0].id) && a.messages.some((m) => m.id === post[1].id), "remaining members read the new messages");
  const dump = await dumpRoom(roomId);
  return { alice, bob, carol, roomId, a, b, c, pre, post, removed, appends: appends.filter((f) => f.t === "append"), dump, bobHeld };
}

const postEnvelopes = (dump: RoomDump, fromEpoch: number) => dump.messages.filter((m) => peekEnvelope(m.env).epoch >= fromEpoch);

// ======================================================================

describe("removeMember: one atomic REMOVE entry", () => {
  it("rotates the key in the REMOVE entry and wraps it only for the remaining members", async () => {
    const s = await removalScenario();
    const { alice, bob, carol, a, b, c, dump } = s;
    expect(s.removed).toMatchObject({ seq: 3, epoch: 4, member: idOf(bob) });

    // Exactly one append: the REMOVE, carrying its wraps.
    expect(s.appends).toHaveLength(1);
    const entry = parseEntry(fromB64u(s.appends[0].entry));
    expect(entry).toMatchObject({ op: Op.REMOVE, seq: 3, epoch: 4, role: Role.NONE });
    expect(b64u(entry.subject)).toBe(idOf(bob));
    expect(entry.keyCommit).toEqual(a.session.logState.keyCommit);
    expect(recipientsOf(s.appends[0].wraps)).toEqual([idOf(alice), idOf(carol)].sort());
    expect(s.appends[0].wraps.every((w: string) => parseWrapRecord(fromB64u(w)).keyEpoch === 4)).toBe(true);
    expect(s.appends[0].bundle).toBeUndefined();
    // ...and the recipients are exactly the members of alice's verified state after the entry.
    expect(recipientsOf(s.appends[0].wraps)).toEqual([...a.session.members.keys()].sort());

    // The server stored the entry with exactly those wraps, and nothing for bob anywhere.
    expect(dump.log.map((r) => r.seq)).toEqual([0, 1, 2, 3]);
    expect(dump.wraps.filter((w) => w.logSeq === 3).map((w) => b64u(w.recipient)).sort()).toEqual([idOf(alice), idOf(carol)].sort());
    expect(dump.wraps.some((w) => b64u(w.recipient) === idOf(bob))).toBe(false);
    expect(dump.bundles.has(idOf(bob))).toBe(false);

    // Remaining members hold the new key; bob does not.
    expect(c.session.availableEpochs).toEqual([3, 4]);
    expect(b.session.availableEpochs).toEqual([2, 3]);
    expect(b.keys.some((k) => k.epoch === 4)).toBe(false);

    // Bob's session ends in its removed state and refuses to act.
    expect(b.session.state).toBe("removed");
    expect(b.session.error?.code).toBe("removed");
    expect(b.membership.at(-1)).toMatchObject({ op: "REMOVE", subject: idOf(bob), epoch: 4, history: false });
    await expect(b.session.sendText("still here?")).rejects.toMatchObject({ code: "removed" });
    await expect(b.session.rekey()).rejects.toMatchObject({ code: "removed" });
    // After a restart the honest server refuses him at the door.
    const b2 = client(bob, s.roomId, { store: b.store });
    await expect(b2.session.connect()).rejects.toMatchObject({ code: "not_member" });
    // The message bodies sent after the removal never reached his session.
    expect(texts(b)).toEqual(["pre: alice", "pre: bob", "pre: carol"]);
  });

  it("is all or nothing: a REMOVE whose wraps do not fit is refused whole", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, admin: a, others: [b] } = await roomWith(alice, [bob, carol]);
    // The wraps are dropped in transit (or a buggy client sends too few).
    a.tap.outbound = (frame) => (frame.t === "append" ? { ...frame, wraps: frame.wraps.slice(1) } : frame);
    await expect(a.session.removeMember(idOf(bob))).rejects.toMatchObject({ code: "bad_wraps" });
    const dump = await dumpRoom(roomId);
    expect(dump.log).toHaveLength(3);
    expect(dump.bundles.has(idOf(bob))).toBe(true);
    expect(a.session.members.has(idOf(bob))).toBe(true);
    expect(a.session.epoch).toBe(3);
    expect(b.session.state).toBe("ready");
    // Done properly, it goes through.
    a.tap.outbound = undefined;
    await a.session.removeMember(idOf(bob));
    await until(() => b.session.state === "removed");
  });

  it("a REMOVE whose reply is lost is recognised in the log after reconnecting, not rebuilt or reported as failed", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const appends = recordOutbound(a);
    let dropped = false;
    a.tap.inbound = (frame, socket) => {
      if (frame.t === "appended" && !dropped) {
        dropped = true;
        setTimeout(() => socket.kill(), 0); // the server stored it; the reply and the socket are lost
        return null;
      }
      return frame;
    };
    const result = await a.session.removeMember(idOf(bob));
    expect(dropped).toBe(true);
    expect(result).toMatchObject({ seq: 3, epoch: 4, member: idOf(bob) });
    expect(appends.filter((f) => f.t === "append")).toHaveLength(1);
    expect(result.hash).toBe(b64u(await sha256(fromB64u(appends.find((f) => f.t === "append")!.entry))));
    // Alice holds the key she generated again, from her own wrap in the log.
    expect(a.session.availableEpochs).toContain(4);
    await until(() => b.session.state === "removed");
    const m = await a.session.sendText("after");
    await until(() => c.messages.some((x) => x.id === m.id));
  });

  it("takes recipients from the verified log, ignoring bundles the server offers", async () => {
    const [alice, bob, carol, mallory] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol"), secretPerson("mallory")]);
    const { admin: a } = await roomWith(alice, [bob, carol]);
    const appends = recordOutbound(a);
    // The server replays carol's ADD with mallory's bundle, and an extra `ready` naming more members.
    const addCarol = a.current().received.find((f) => f.t === "log" && f.seq === 2) ?? null;
    a.current().deliver({ t: "log", seq: 2, entry: addCarol?.entry ?? "", wraps: [], bundle: b64u(mallory.bundle) });
    a.current().deliver({ t: "ready", epoch: 9, rekey_pending: false, log_head: 2, log_hash: "", msg_head: 0, members: [idOf(mallory)] });
    await settle();
    await a.session.removeMember(idOf(bob));
    const frame = appends.find((f) => f.t === "append")!;
    expect(recipientsOf(frame.wraps)).toEqual([idOf(alice), idOf(carol)].sort());
    // Each wrap uses the recipient's own verified bundle (its X25519 key decrypts it).
    expect(a.session.bundleOf(idOf(carol))?.bytes).toEqual(carol.bundle);
  });
});

describe("a removed member with everything a dishonest server holds", () => {
  it("cannot read post-removal messages through the session, given every row the server stores", async () => {
    const s = await removalScenario();
    const { bob, b, dump } = s;
    // Bob's legitimately held keys (epochs 2, 3), on a device that re-reads the room from scratch.
    // The server hands him the whole log, every wrap of every entry (whoever it is addressed to), and every message.
    const server = fakeServer(dump);
    const b2 = client(bob, s.roomId, { store: keysOnly(b.store), socketFactory: server.factory, reconnect: false });
    await expect(b2.session.connect()).rejects.toMatchObject({ code: "removed" });
    expect(b2.session.state).toBe("removed");
    // He reads the history from before his removal...
    expect(texts(b2)).toEqual(["pre: alice", "pre: bob", "pre: carol"]);
    // ...and nothing after it: both post-removal envelopes are rejected for want of a key.
    expect(b2.rejected.map((r) => [r.code, r.claimedEpoch])).toEqual([
      ["no_key", 4],
      ["no_key", 4],
    ]);
    // Every wrap for epoch 4 was tried and refused.
    const epoch4 = b2.keys.filter((k) => k.epoch === 4);
    expect(epoch4).toHaveLength(2);
    expect(epoch4.every((k) => !k.ok && k.code === "wrong_recipient")).toBe(true);
    expect(b2.keys.some((k) => k.ok)).toBe(false);
    expect(b2.session.availableEpochs).toEqual([2, 3]);
  });

  it("cannot read them even when the server hides the REMOVE so his session stays live", async () => {
    const s = await removalScenario();
    const { bob, b, dump } = s;
    const removeSeq = s.removed.seq;
    // Withhold the REMOVE (so his session never stops), attach every wrap the server
    // holds (all entries, all recipients, epoch 4 included) to every log frame, serve
    // the post-removal envelopes as history, then push them again live.
    const allWraps = dump.wraps.map((w) => w.wrap);
    const post = postEnvelopes(dump, 4);
    const server = fakeServer(dump, {
      logUpTo: removeSeq - 1,
      wrapsFor: () => allWraps,
      pushAfterSync: post.map((m, i) => ({ ...m, seq: 100 + i })),
    });
    const b2 = client(bob, s.roomId, { store: keysOnly(b.store), socketFactory: server.factory, reconnect: false });
    await b2.session.connect();
    expect(b2.session.state).toBe("ready");
    expect(b2.session.epoch).toBe(3);
    await until(() => b2.rejected.length >= 4, "history and pushed post-removal envelopes rejected");
    await settle(100);
    expect(texts(b2)).toEqual(["pre: alice", "pre: bob", "pre: carol"]);
    expect(b2.rejected.every((r) => r.claimedEpoch === 4 && (r.code === "no_key" || r.code === "future_epoch"))).toBe(true);
    expect(b2.rejected.filter((r) => r.code === "future_epoch").length).toBeGreaterThanOrEqual(2);
    expect(b2.keys.some((k) => k.epoch === 4 && k.ok)).toBe(false);
    expect(b2.session.availableEpochs).toEqual([2, 3]);
    b2.session.close();
  });

  it("his session ends removed even when the REMOVE arrives just after the sync, before it goes live", async () => {
    const s = await removalScenario();
    const server = fakeServer(s.dump, { logUpTo: s.removed.seq - 1, pushLogAfterSync: [s.removed.seq] });
    const b2 = client(s.bob, s.roomId, { store: keysOnly(s.b.store), socketFactory: server.factory, reconnect: false });
    await expect(b2.session.connect()).rejects.toMatchObject({ code: "removed" });
    expect(b2.session.state).toBe("removed");
    expect(b2.session.members.has(idOf(s.bob))).toBe(false);
  });

  it("cannot unwrap the new key or decrypt any post-removal envelope with any key he holds (direct attack)", async () => {
    const s = await removalScenario();
    const { alice, bob, carol, b, c, dump } = s;
    const roomId = fromB64u(s.roomId);
    const { identities, x25519Pubs } = keysInDump(dump, [bob.bundle]);
    const post = postEnvelopes(dump, 4).map((m) => m.env);
    expect(post).toHaveLength(2);
    // Every wrap the server stores (all epochs, all recipients) plus the wraps uploaded with the REMOVE as sent.
    const wraps = [...dump.wraps.map((w) => w.wrap), ...s.appends[0].wraps.map(fromB64u)];
    expect(wraps.filter((w) => parseWrapRecord(w).keyEpoch === 4)).toHaveLength(4);

    const asBob = await bruteForce({
      roomId,
      x25519Private: bob.secret.x25519,
      ownPub: bob.identity.ed25519Pub,
      roomKeys: s.bobHeld,
      wraps,
      envelopes: post,
      identities,
      x25519Pubs,
      epochs: [1, 2, 3, 4],
    });
    expect(asBob.attempts).toBeGreaterThan(200);
    expect(asBob.recoveredKeys).toEqual([]);
    expect(asBob.plaintexts).toEqual([]);

    // None of his keys is the epoch-4 key, under any reading.
    const commit4 = dump.log.map((r) => parseEntry(r.entry)).find((e) => e.epoch === 4 && e.op === Op.REMOVE)!.keyCommit;
    for (const key of s.bobHeld) expect(await computeKeyCommit(key.raw, roomId, 4)).not.toEqual(commit4);

    // Through the library: the wraps are refused as someone else's, and relabelled to him they do not open.
    for (const wrap of wraps.filter((w) => parseWrapRecord(w).keyEpoch === 4)) {
      const options = { identity: bob.identity, roomId, signer: alice.identity.ed25519Pub, expectedEpoch: 4, expectedCommit: commit4, keepRaw: true };
      await expect(unwrapRoomKey(wrap, options)).rejects.toMatchObject({ code: "wrong_recipient" });
      const relabelled = wrap.slice();
      relabelled.set(bob.identity.ed25519Pub, 0);
      await expect(unwrapRoomKey(relabelled, options)).rejects.toMatchObject({ code: "decrypt_failed" });
    }
    // openMessage with each held key presented as the epoch-4 key.
    for (const held of b.store.getRoomKeys()) {
      const posing: RoomKey = { ...held, epoch: 4 };
      for (const env of post) {
        const error = (await openMessage(env, {
          roomId,
          epoch: 4,
          roomKey: posing,
          allowedSenders: [alice.identity.ed25519Pub, carol.identity.ed25519Pub],
          isLogHeadAcceptable: () => true,
          isSeen: () => false,
        }).catch((e: CryptoError) => e)) as CryptoError;
        expect(error.code).toBe("decrypt_failed");
      }
    }

    // Controls, so the negatives above are not vacuous: the same attack code reads
    // what it should. Bob reads the pre-removal envelopes with his keys...
    const preEnvelopes = dump.messages.filter((m) => peekEnvelope(m.env).epoch === 3).map((m) => m.env);
    const bobPre = await bruteForce({ roomId, x25519Private: bob.secret.x25519, ownPub: bob.identity.ed25519Pub, roomKeys: s.bobHeld, wraps: [], envelopes: preEnvelopes, identities, x25519Pubs, epochs: [3] });
    expect(bobPre.plaintexts.map((p) => p.text)).toEqual(["pre: alice", "pre: bob", "pre: carol"]);
    // ...and carol, a remaining member, recovers the epoch-4 key from the same wraps and reads both.
    const asCarol = await bruteForce({
      roomId,
      x25519Private: carol.secret.x25519,
      ownPub: carol.identity.ed25519Pub,
      roomKeys: [],
      wraps: dump.wraps.filter((w) => w.keyEpoch === 4).map((w) => w.wrap),
      envelopes: post,
      identities,
      x25519Pubs,
      epochs: [4],
    });
    expect(asCarol.recoveredKeys.map((k) => k.epoch)).toEqual([4]);
    expect(asCarol.recoveredKeys[0].raw).toEqual(c.store.getRoomKeys().find((k) => k.epoch === 4)!.raw);
    expect(asCarol.plaintexts.map((p) => p.text)).toEqual(["post: alice", "post: carol"]);
  });
});

describe("what must still work after a removal", () => {
  it("remaining members read new messages and all pre-removal history, also after restarts", async () => {
    const s = await removalScenario();
    const { alice, carol, a, c } = s;
    expect(texts(c)).toEqual(["pre: alice", "pre: bob", "pre: carol", "post: alice", "post: carol"]);
    expect(texts(a)).toEqual(["pre: alice", "pre: bob", "pre: carol", "post: alice", "post: carol"]);

    // Restart from the persisted store: old epoch keys are still there.
    a.session.close();
    c.session.close();
    const c2 = client(carol, s.roomId, { store: c.store });
    await c2.session.connect();
    expect(c2.session.availableEpochs).toEqual([3, 4]);
    // A device that re-reads everything with the stored keys reads all of it, across the removal.
    const c3 = client(carol, s.roomId, { store: keysOnly(c.store) });
    await c3.session.connect();
    expect(texts(c3)).toEqual(["pre: alice", "pre: bob", "pre: carol", "post: alice", "post: carol"]);
    const a3 = client(alice, s.roomId, { store: keysOnly(a.store) });
    await a3.session.connect();
    expect(a3.session.availableEpochs).toEqual([1, 2, 3, 4]);
    expect(texts(a3)).toEqual(["pre: alice", "pre: bob", "pre: carol", "post: alice", "post: carol"]);
    expect(a3.rejected).toEqual([]);
    // And they can go on talking.
    const m = await c3.session.sendText("onwards");
    expect(m.epoch).toBe(4);
    await until(() => a3.messages.some((x) => x.id === m.id));
  });

  it("keeps old epoch keys across restarts when keys are stored without raw bytes", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, admin: a } = await roomWith(alice, [bob, carol]);
    const store = new MemoryStore();
    const c = client(carol, roomId, { store, keepRawKeys: false });
    await c.session.connect();
    await a.session.sendText("before");
    await a.session.removeMember(idOf(bob));
    await a.session.sendText("after");
    await until(() => c.messages.length === 2);
    c.session.close();
    expect(store.getRoomKeys().map((k) => [k.epoch, k.raw])).toEqual([
      [3, null],
      [4, null],
    ]);
    const fresh = new MemoryStore();
    for (const key of store.getRoomKeys()) fresh.putRoomKey(key);
    const c2 = client(carol, roomId, { store: fresh, keepRawKeys: false });
    await c2.session.connect();
    expect(texts(c2)).toEqual(["before", "after"]);
  });

  it("a re-added member reads only from the re-add onwards, unless history is shared", async () => {
    const s = await removalScenario();
    const { alice, bob, a, b } = s;
    await a.session.sendText("gap: bob is out");
    const readd = await a.session.addMember(bob.bundle);
    expect(readd.epoch).toBe(5);
    await a.session.sendText("after re-add");

    // A new device: he replays the whole log, including his REMOVE, and ends up a member.
    const fresh = client(bob, s.roomId);
    await fresh.session.connect();
    expect(fresh.session.state).toBe("ready");
    expect(fresh.membership.map((m) => m.op)).toEqual(["GENESIS", "ADD", "ADD", "REMOVE", "ADD"]);
    expect(fresh.session.availableEpochs).toEqual([5]);
    expect(texts(fresh)).toEqual(["after re-add"]);
    expect(fresh.rejected.every((r) => r.code === "no_key" && (r.claimedEpoch ?? 0) < 5)).toBe(true);
    expect(fresh.rejected).toHaveLength(6);

    // His old device: keeps his earlier epochs, never gets the gap epoch.
    const old = client(bob, s.roomId, { store: b.store });
    await old.session.connect();
    expect(old.session.availableEpochs).toEqual([2, 3, 5]);
    expect(texts(old)).toEqual(["after re-add"]);
    expect(old.rejected.map((r) => [r.code, r.claimedEpoch])).toEqual([
      ["no_key", 4],
      ["no_key", 4],
      ["no_key", 4],
    ]);
    // Live from here on.
    const live = await a.session.sendText("live after re-add");
    await until(() => fresh.messages.some((m) => m.id === live.id) && old.messages.some((m) => m.id === live.id));

    // Removed again, then re-added with history shared: reads everything.
    await a.session.removeMember(idOf(bob));
    await until(() => fresh.session.state === "removed" && old.session.state === "removed");
    await a.session.addMember(bob.bundle, { shareHistory: true });
    const withHistory = client(bob, s.roomId);
    await withHistory.session.connect();
    expect(withHistory.session.availableEpochs).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(texts(withHistory)).toEqual([
      "pre: alice",
      "pre: bob",
      "pre: carol",
      "post: alice",
      "post: carol",
      "gap: bob is out",
      "after re-add",
      "live after re-add",
    ]);
    void alice;
  });
});

describe("who may remove whom", () => {
  it("a plain member cannot remove; an admin cannot REMOVE themselves; only members can be removed", async () => {
    const [alice, bob, carol, mallory] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol"), secretPerson("mallory")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const bobOut = recordOutbound(b);
    await expect(b.session.removeMember(idOf(carol))).rejects.toMatchObject({ code: "not_admin" });
    await expect(b.session.appendEntry({ op: Op.REMOVE, subject: carol.identity.ed25519Pub })).rejects.toMatchObject({ code: "not_admin" });
    expect(bobOut.filter((f) => f.t === "append")).toEqual([]); // refused before anything was sent

    // A hand-built REMOVE from a plain member is refused by the server too.
    const state = b.session.logState;
    const forged = await buildEntry(bob.identity, {
      roomId: state.roomId,
      seq: state.seq + 1,
      prevHash: state.headHash,
      op: Op.REMOVE,
      epoch: state.epoch + 1,
      keyCommit: crypto.getRandomValues(new Uint8Array(32)),
      subject: carol.identity.ed25519Pub,
    });
    b.current().ws.send(JSON.stringify({ t: "append", cid: "forged", entry: b64u(forged), wraps: [] }));
    const reply = await until(() => b.current().received.find((f) => f.cid === "forged"));
    expect(reply).toMatchObject({ t: "error", code: "bad_entry" });

    // An admin removing themselves: refused by the API, by the client's verifier and by the server.
    await expect(a.session.removeMember(idOf(alice))).rejects.toMatchObject({ code: "bad_argument" });
    await expect(a.session.appendEntry({ op: Op.REMOVE, subject: alice.identity.ed25519Pub })).rejects.toMatchObject({ code: "invalid_entry" });
    const self = await buildEntry(alice.identity, {
      roomId: state.roomId,
      seq: state.seq + 1,
      prevHash: state.headHash,
      op: Op.REMOVE,
      epoch: state.epoch + 1,
      keyCommit: crypto.getRandomValues(new Uint8Array(32)),
      subject: alice.identity.ed25519Pub,
    });
    a.current().ws.send(JSON.stringify({ t: "append", cid: "self", entry: b64u(self), wraps: [] }));
    expect(await until(() => a.current().received.find((f) => f.cid === "self"))).toMatchObject({ t: "error", code: "bad_entry" });

    // Not a member, or not an identity at all.
    await expect(a.session.removeMember(idOf(mallory))).rejects.toMatchObject({ code: "not_a_member" });
    await expect(a.session.removeMember("not an id")).rejects.toMatchObject({ code: "bad_argument" });
    await expect(a.session.removeMember(new Uint8Array(31))).rejects.toMatchObject({ code: "bad_argument" });

    // The last admin cannot leave a room with other members; a member can.
    await expect(a.session.leave()).rejects.toMatchObject({ code: "last_admin" });
    expect((await dumpRoom(roomId)).log).toHaveLength(3); // nothing was appended
    expect(c.session.state).toBe("ready");
  });
});

describe("races", () => {
  it("two admins remove the same member at once: one REMOVE, the other fails with not_a_member", async () => {
    const [alice, bob, carol, dave] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol"), secretPerson("dave")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol, dave]);
    await a.session.appendEntry({ op: Op.SET_ROLE, subject: carol.identity.ed25519Pub, role: Role.ADMIN });
    await until(() => c.session.members.get(idOf(carol)) === Role.ADMIN);
    const errors: string[] = [];
    c.tap.inbound = (frame) => {
      if (frame.t === "error") errors.push(frame.code);
      return frame;
    };
    const hold = holdFirst(c, "append");
    const carolRemove = c.session.removeMember(idOf(bob));
    await until(() => hold.held(), "carol's REMOVE is in flight");
    await a.session.removeMember(idOf(bob));
    hold.release();
    await expect(carolRemove).rejects.toMatchObject({ code: "not_a_member" });
    expect(errors).toContain("log_conflict");
    expect(hold.all).toHaveLength(1); // carol did not build a second REMOVE

    const dump = await dumpRoom(roomId);
    const removes = dump.log.map((r) => parseEntry(r.entry)).filter((e) => e.op === Op.REMOVE);
    expect(removes).toHaveLength(1);
    expect(c.session.epoch).toBe(5);
    await until(() => b.session.state === "removed");
    const m = await c.session.sendText("after");
    expect(m.epoch).toBe(5);
  });

  it("two admins remove different members at once: the loser rebuilds with a new key for the new member set", async () => {
    const [alice, bob, carol, dave] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol"), secretPerson("dave")]);
    const { roomId, admin: a, others: [b, c, d] } = await roomWith(alice, [bob, carol, dave]);
    await a.session.appendEntry({ op: Op.SET_ROLE, subject: carol.identity.ed25519Pub, role: Role.ADMIN });
    await until(() => c.session.members.get(idOf(carol)) === Role.ADMIN);
    const hold = holdFirst(c, "append");
    const carolRemove = c.session.removeMember(idOf(dave));
    await until(() => hold.held(), "carol's REMOVE of dave is in flight");
    await a.session.removeMember(idOf(bob)); // seq 5, epoch 5
    hold.release();
    const result = await carolRemove;
    expect(result).toMatchObject({ seq: 6, epoch: 6, member: idOf(dave) });

    // The first attempt (refused) was built on the old state; the retry on the new one, with a fresh key.
    expect(hold.all).toHaveLength(2);
    const [first, second] = hold.all.map((f) => ({ entry: parseEntry(fromB64u(f.entry)), wraps: recipientsOf(f.wraps) }));
    expect(first.entry.epoch).toBe(5);
    expect(first.wraps).toContain(idOf(bob));
    expect(second.entry.epoch).toBe(6);
    expect(second.wraps).toEqual([idOf(alice), idOf(carol)].sort());
    expect(second.entry.keyCommit).not.toEqual(first.entry.keyCommit);

    const dump = await dumpRoom(roomId);
    expect(dump.log).toHaveLength(7);
    const refusedWraps = new Set<string>(hold.all[0].wraps);
    expect(dump.wraps.some((w) => refusedWraps.has(b64u(w.wrap)))).toBe(false); // the refused attempt left nothing behind
    await until(() => b.session.state === "removed" && d.session.state === "removed");
    expect(b.session.availableEpochs).toEqual([2, 3, 4]);
    expect(d.session.availableEpochs).toEqual([4, 5]); // dave was in epoch 5, not 6
    await until(() => a.session.epoch === 6);
    const m = await a.session.sendText("epoch 6");
    await until(() => c.messages.some((x) => x.id === m.id));
  });

  it("a send in flight during a removal is retried on the new epoch; the removed member cannot read the retry", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const bobHeld = rawKeys(b.store);
    const hold = holdFirst(c, "send");
    const sending = c.session.sendText("racing the removal");
    await until(() => hold.held(), "carol's send is in flight");
    await a.session.removeMember(idOf(bob));
    hold.release();
    const sent = await sending;
    expect(sent.epoch).toBe(4);
    expect(hold.all.map(envEpoch)).toEqual([3, 4]); // sealed on 3, refused (stale_epoch), resealed on 4
    await until(() => a.messages.some((m) => m.id === sent.id));
    expect(b.messages.some((m) => m.text === "racing the removal")).toBe(false);

    // What the server stored is the epoch-4 envelope only; bob cannot open it.
    const dump = await dumpRoom(roomId);
    expect(dump.messages.map((m) => peekEnvelope(m.env).epoch)).toEqual([4]);
    const { identities, x25519Pubs } = keysInDump(dump, [bob.bundle]);
    const attack = (envelopes: Uint8Array[]) =>
      bruteForce({
        roomId: fromB64u(roomId),
        x25519Private: bob.secret.x25519,
        ownPub: bob.identity.ed25519Pub,
        roomKeys: bobHeld,
        wraps: dump.wraps.map((w) => w.wrap),
        envelopes,
        identities,
        x25519Pubs,
        epochs: [1, 2, 3, 4],
      });
    expect((await attack(dump.messages.map((m) => m.env))).plaintexts).toEqual([]);

    // LIMITATION (SPEC §11, "withhold ... a dishonest one can accept them for a removed
    // member to read"): the first attempt was sealed on epoch 3 before carol knew of the
    // removal. An honest server refused and dropped it; a dishonest one can keep it, and
    // bob reads the same text that carol then resent on epoch 4.
    const refused = fromB64u(hold.all[0].env);
    expect((await attack([refused])).plaintexts.map((p) => p.text)).toEqual(["racing the removal"]);
  });

  it("after a LEAVE, the next send appends REKEY first; the leaver cannot read it", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const bobHeld = rawKeys(b.store);
    const left = await b.session.leave();
    expect(left).toMatchObject({ seq: 3, epoch: 3 }); // LEAVE does not rotate
    expect(b.session.state).toBe("removed");
    await until(() => a.session.rekeyPending && c.session.rekeyPending, "the others see rekey-pending");
    expect(c.session.members.has(idOf(bob))).toBe(false);

    const out = recordOutbound(c);
    const sent = await c.session.sendText("after bob left");
    expect(sent.epoch).toBe(4);
    expect(out.filter((f) => f.t === "append" || f.t === "send").map((f) => f.t)).toEqual(["append", "send"]);
    const rekey = parseEntry(fromB64u(out.find((f) => f.t === "append")!.entry));
    expect(rekey).toMatchObject({ op: Op.REKEY, epoch: 4, seq: 4 });
    expect(recipientsOf(out.find((f) => f.t === "append")!.wraps)).toEqual([idOf(alice), idOf(carol)].sort());
    expect(c.membership.map((m) => m.op).slice(-2)).toEqual(["LEAVE", "REKEY"]);
    await until(() => a.messages.some((m) => m.id === sent.id));

    const dump = await dumpRoom(roomId);
    const { identities, x25519Pubs } = keysInDump(dump, [bob.bundle]);
    const attack = await bruteForce({
      roomId: fromB64u(roomId),
      x25519Private: bob.secret.x25519,
      ownPub: bob.identity.ed25519Pub,
      roomKeys: bobHeld,
      wraps: dump.wraps.map((w) => w.wrap),
      envelopes: dump.messages.map((m) => m.env),
      identities,
      x25519Pubs,
      epochs: [1, 2, 3, 4],
    });
    expect(attack.recoveredKeys).toEqual([]);
    expect(attack.plaintexts).toEqual([]);

    // An admin may leave when another admin remains.
    await a.session.appendEntry({ op: Op.SET_ROLE, subject: carol.identity.ed25519Pub, role: Role.ADMIN });
    await a.session.leave();
    expect(a.session.state).toBe("removed");
    await until(() => c.session.rekeyPending);
    expect((await c.session.sendText("alone")).epoch).toBe(5);
  });

  it("a client offline during a removal catches up and never sends on the old epoch", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const bobHeld = rawKeys(b.store);
    c.session.close();
    await a.session.removeMember(idOf(bob));
    await a.session.sendText("while carol was away");

    const c2 = client(carol, roomId, { store: c.store });
    const out = recordOutbound(c2);
    await c2.session.connect();
    expect(c2.session.epoch).toBe(4);
    expect(c2.session.members.has(idOf(bob))).toBe(false);
    expect(texts(c2)).toEqual(["while carol was away"]);
    const sent = await c2.session.sendText("carol is back");
    expect(sent.epoch).toBe(4);
    expect(out.filter((f) => f.t === "send").map(envEpoch)).toEqual([4]);

    // Same with a dropped socket and a send queued during the outage, while the
    // removal happens: the queued send goes out once, on the new epoch.
    const [dave] = await Promise.all([secretPerson("dave")]);
    await a.session.addMember(dave.bundle); // epoch 5
    const d = client(dave, roomId);
    await d.session.connect();
    await until(() => c2.session.epoch === 5);
    const held: [Frame, TapSocket][] = [];
    let blocked = true;
    c2.tap.inbound = (frame, socket) => {
      if (!blocked) return frame;
      held.push([frame, socket]);
      return null;
    };
    c2.current().kill();
    const queued = c2.session.sendText("queued during the outage");
    await until(() => c2.tap.sockets.length === 2, "carol is reconnecting");
    await a.session.removeMember(idOf(dave)); // epoch 6
    blocked = false;
    for (const [frame, socket] of held) if (socket === c2.current()) socket.deliver(frame);
    const q = await queued;
    expect(q.epoch).toBe(6);
    expect(out.filter((f) => f.t === "send").map(envEpoch)).toEqual([4, 6]);
    await until(() => a.messages.some((m) => m.id === q.id));

    const dump = await dumpRoom(roomId);
    const { identities, x25519Pubs } = keysInDump(dump, [bob.bundle]);
    const attack = await bruteForce({
      roomId: fromB64u(roomId),
      x25519Private: bob.secret.x25519,
      ownPub: bob.identity.ed25519Pub,
      roomKeys: bobHeld,
      wraps: dump.wraps.map((w) => w.wrap),
      envelopes: dump.messages.map((m) => m.env),
      identities,
      x25519Pubs,
      epochs: [1, 2, 3, 4, 5, 6],
    });
    expect(attack.plaintexts).toEqual([]);
    void b;
  });
});

describe("LIMITATION: withholding a bundle blocks removal from a new device", () => {
  it("an admin on a device without a remaining member's bundle cannot remove anyone; the target keeps reading", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, others: [b, c] } = await roomWith(alice, [bob, carol]);
    // Alice on a new device; the server strips carol's bundle from the ADD frame (SPEC §11 allows it).
    const a2 = client(alice, roomId);
    a2.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 2 ? { ...frame, bundle: undefined } : frame);
    await a2.session.connect();
    expect(a2.session.bundleOf(idOf(carol))).toBeUndefined();
    await expect(a2.session.removeMember(idOf(bob))).rejects.toMatchObject({ code: "no_bundle" });
    expect(a2.session.members.has(idOf(bob))).toBe(true);
    const m = await c.session.sendText("bob can still read this");
    await until(() => b.messages.some((x) => x.id === m.id));
  });
});

describe("LIMITATION: a dishonest server can fork a member off before it sees the REMOVE", () => {
  it("the forked member's later rotations include the removed member, until the fork is shown to it", async () => {
    const [alice, bob, carol] = await Promise.all([secretPerson("alice"), secretPerson("bob"), secretPerson("carol")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    // The server hides everything from seq 3 on from carol and answers her writes itself.
    const carolWrites: Frame[] = [];
    c.tap.inbound = (frame) => ((frame.t === "log" && frame.seq >= 3) || frame.t === "msg" ? null : frame);
    c.tap.outbound = (frame, socket) => {
      if (frame.t === "append") {
        carolWrites.push(frame);
        const entry = fromB64u(frame.entry);
        void sha256(entry).then((hash) => socket.deliver({ t: "appended", cid: frame.cid, seq: parseEntry(entry).seq, hash: b64u(hash) }));
        return null;
      }
      if (frame.t === "send") {
        carolWrites.push(frame);
        socket.deliver({ t: "ack", cid: frame.cid, seq: 1000, at: Date.now() });
        return null;
      }
      return frame;
    };
    await a.session.removeMember(idOf(bob)); // the real log: seq 3 REMOVE bob, epoch 4
    await until(() => b.session.state === "removed");
    await settle();
    expect(c.session.members.has(idOf(bob))).toBe(true); // carol never saw it

    await c.session.rekey(); // carol's fork: seq 3 REKEY, epoch 4', wrapped for bob too
    const sent = await c.session.sendText("carol, after bob's removal");
    expect(sent.epoch).toBe(4);
    const rekey = carolWrites.find((f) => f.t === "append")!;
    expect(recipientsOf(rekey.wraps)).toContain(idOf(bob));

    // Bob, removed, takes his wrap from carol's fork and reads her message.
    const forkEntry = parseEntry(fromB64u(rekey.entry));
    const bobWrap = rekey.wraps.map(fromB64u).find((w: Uint8Array) => b64u(parseWrapRecord(w).recipient) === idOf(bob))!;
    const key = await unwrapRoomKey(bobWrap, {
      identity: bob.identity,
      roomId: fromB64u(roomId),
      signer: carol.identity.ed25519Pub,
      expectedEpoch: 4,
      expectedCommit: forkEntry.keyCommit,
    });
    const env = fromB64u(carolWrites.find((f) => f.t === "send")!.env);
    const opened = await openMessage(env, {
      roomId: fromB64u(roomId),
      epoch: 4,
      roomKey: key,
      allowedSenders: [carol.identity.ed25519Pub],
      isLogHeadAcceptable: () => true,
          isSeen: () => false,
    });
    expect(new TextDecoder().decode(opened.body)).toBe("carol, after bob's removal");

    // The fork is detected as soon as carol is shown the real log.
    c.session.close();
    const c2 = client(carol, roomId, { store: c.store });
    await expect(c2.session.connect()).rejects.toMatchObject({ code: "log_fork" });
  });
});
