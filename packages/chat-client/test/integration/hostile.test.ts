/**
 * The server is an untrusted relay. These tests make the (otherwise real)
 * server misbehave by tampering with frames on the way to the session, and
 * check that the session notices and refuses, observably.
 */
import {
  b64u,
  buildEntry,
  buildKeyBundle,
  fromB64u,
  generateRoomKey,
  type LogState,
  Op,
  prepareEntry,
  type RoomKey,
  sealMessage,
  verifyKeyBundle,
  wrapRoomKeys,
} from "chat-crypto";
import { describe, expect, it } from "vitest";
import { MemoryStore, type RoomSession } from "../../src/index.js";
import { client, type Frame, person, roomWith, settle, texts, until } from "./harness";

const keyOf = (session: RoomSession, epoch: number): RoomKey => (session as any).keyFor(epoch);

describe("hostile server: the membership log", () => {
  it("fails on a forged log entry (signed by a non-member)", async () => {
    const [alice, bob, mallory] = await Promise.all([person("alice"), person("bob"), person("mallory")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const state: LogState = b.session.logState;
    // Mallory (not a member) signs an ADD of herself at the next seq.
    const forged = await buildEntry(mallory.identity, {
      roomId: state.roomId,
      seq: state.seq + 1,
      prevHash: state.headHash,
      op: Op.ADD,
      epoch: state.epoch + 1,
      keyCommit: crypto.getRandomValues(new Uint8Array(32)),
      subject: mallory.identity.ed25519Pub,
      role: 2,
    });
    b.current().deliver({ t: "log", seq: state.seq + 1, entry: b64u(forged), wraps: [], bundle: b64u(mallory.bundle) });
    await until(() => b.session.state === "failed", "bob fails");
    expect(b.session.error?.code).toBe("invalid_log");
    expect(b.session.members.has(mallory.identity.id)).toBe(false);
    expect(b.store.getPinnedHead()?.seq).toBe(1); // the forged entry was not pinned
    await expect(b.session.sendText("x")).rejects.toMatchObject({ code: "invalid_log" });
    // Alice is unaffected.
    expect(a.session.state).toBe("ready");
  });

  it("fails on an altered log entry", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId } = await roomWith(alice, [bob]);
    const b = client(bob, roomId);
    b.tap.inbound = (frame) => {
      if (frame.t === "log" && frame.seq === 1) {
        const entry = fromB64u(frame.entry);
        entry[163] = 2; // promote bob to admin in the ADD
        return { ...frame, entry: b64u(entry) };
      }
      return frame;
    };
    await expect(b.session.connect()).rejects.toMatchObject({ code: "invalid_log" });
    expect(b.session.state).toBe("failed");
  });

  it("refuses a log that forks from the pinned head", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin: a } = await roomWith(alice, [bob]);
    const store = new MemoryStore();
    const b = client(bob, roomId, { store });
    await b.session.connect();
    expect(store.getPinnedHead()?.seq).toBe(1);
    b.session.close();

    // A valid alternative seq 1, signed by the real admin (e.g. a key compromise
    // or a server replaying an abandoned branch): a REKEY instead of the ADD.
    const genesisOnly = await (async () => {
      const probe = client(alice, roomId);
      probe.tap.inbound = (frame) => (frame.t === "log" && frame.seq > 0 ? null : frame.t === "synced" ? { ...frame, log_head: 0 } : frame);
      await probe.session.connect();
      probe.session.close();
      return probe.session.logState;
    })();
    expect(genesisOnly.seq).toBe(0);
    const fork = await prepareEntry(genesisOnly, alice.identity, {
      op: Op.REKEY,
      bundleFor: () => a.session.bundleOf(alice.identity.id),
    });

    const b2 = client(bob, roomId, { store });
    b2.tap.inbound = (frame) => {
      if (frame.t === "log" && frame.seq === 1) return { ...frame, entry: b64u(fork.entry), wraps: [], bundle: undefined };
      if (frame.t === "log" && frame.seq > 1) return null;
      return frame;
    };
    await expect(b2.session.connect()).rejects.toMatchObject({ code: "log_fork" });
    expect(b2.session.state).toBe("failed");
    expect(store.getPinnedHead()?.seq).toBe(1);
  });

  it("refuses a log rolled back to before the pinned head", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin: a } = await roomWith(alice, [bob]);
    await a.session.rekey();
    const store = new MemoryStore();
    const b = client(bob, roomId, { store });
    await b.session.connect();
    expect(store.getPinnedHead()?.seq).toBe(2);
    b.session.close();

    const b2 = client(bob, roomId, { store });
    b2.tap.inbound = (frame) => {
      if (frame.t === "log" && frame.seq === 2) return null;
      if (frame.t === "synced") return { ...frame, log_head: 1 };
      return frame;
    };
    await expect(b2.session.connect()).rejects.toMatchObject({ code: "log_fork" });
  });

  it("refuses a log the server says is longer than what it sent (withheld entries)", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin: a } = await roomWith(alice, [bob]);
    await a.session.rekey();
    const b = client(bob, roomId);
    b.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 2 ? null : frame);
    await expect(b.session.connect()).rejects.toMatchObject({ code: "log_incomplete" });
  });
});

describe("hostile server: keys and bundles", () => {
  it("discards a wrap whose key does not match the log's key commitment", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin: a } = await roomWith(alice, [bob]);
    await a.session.sendText("in epoch 2");
    const bobBundle = await verifyKeyBundle(bob.bundle, { expected: bob.identity.ed25519Pub });
    // A well-formed wrap, from the right signer, of the wrong key.
    const wrongKey = await generateRoomKey(fromB64u(roomId), 2);
    const [badWrap] = await wrapRoomKeys({
      roomId: fromB64u(roomId),
      signer: alice.identity.ed25519Pub,
      items: [{ roomKey: wrongKey, recipient: bobBundle }],
    });
    const b = client(bob, roomId);
    b.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 1 ? { ...frame, wraps: [b64u(badWrap)] } : frame);
    await b.session.connect();
    expect(b.keys).toMatchObject([{ epoch: 2, ok: false, code: "key_commit_mismatch" }]);
    expect(b.session.availableEpochs).toEqual([]);
    expect(b.messages).toEqual([]);
    expect(b.rejected).toMatchObject([{ code: "no_key", claimedEpoch: 2 }]);
    expect(b.store.getRoomKeys()).toEqual([]);
    // Bob cannot read epoch 2, but he is not stuck: to send he rotates to a key of his own making.
    const sent = await b.session.sendText("x");
    expect(sent.epoch).toBe(3);
    expect(b.session.availableEpochs).toEqual([3]);
    await until(() => a.messages.some((m) => m.text === "x"));
    expect(a.session.epoch).toBe(3);
  });

  it("discards a wrap that was tampered with", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId } = await roomWith(alice, [bob]);
    const b = client(bob, roomId);
    b.tap.inbound = (frame) => {
      if (frame.t !== "log" || frame.seq !== 1) return frame;
      const wrap = fromB64u(frame.wraps[0]);
      wrap[100] ^= 1;
      return { ...frame, wraps: [b64u(wrap)] };
    };
    await b.session.connect();
    expect(b.keys).toMatchObject([{ epoch: 2, ok: false, code: "decrypt_failed" }]);
  });

  it("refuses a substituted key bundle and never wraps to it", async () => {
    const [alice, bob, carol, mallory] = await Promise.all([person("alice"), person("bob"), person("carol"), person("mallory")]);
    const { roomId, admin: a } = await roomWith(alice, [bob, carol]);
    // The server hands bob mallory's bundle for carol, then one with carol's key but mallory's X25519 key.
    const spliced = carol.bundle.slice();
    spliced.set(mallory.bundle.subarray(34, 66), 34);
    let variant = 0;
    const b = client(bob, roomId);
    b.tap.inbound = (frame) => {
      if (frame.t === "log" && frame.seq === 2) return { ...frame, bundle: b64u(variant++ === 0 ? mallory.bundle : spliced) };
      return frame;
    };
    await b.session.connect();
    expect(b.errors.map((e) => e.code)).toEqual(["bad_bundle"]);
    expect(b.errors[0].message).toContain("wrong_identity");
    expect(b.session.bundleOf(carol.identity.id)).toBeUndefined();
    // Bob cannot rotate the key without a verified bundle for every member.
    await expect(b.session.rekey()).rejects.toMatchObject({ code: "no_bundle" });

    await b.session.resync(); // the log frames come again with the spliced bundle (seq 2 is already verified: ignored)
    expect(b.session.bundleOf(carol.identity.id)).toBeUndefined();
    const b2 = client(bob, roomId);
    b2.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 2 ? { ...frame, bundle: b64u(spliced) } : frame);
    await b2.session.connect();
    expect(b2.errors.map((e) => e.code)).toEqual(["bad_bundle"]);
    expect(b2.errors[0].message).toContain("not the bundle the log entry commits to");
    void a;
  });

  it("refuses a bundle older than one already seen for that identity", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId } = await roomWith(alice, [bob]);
    const store = new MemoryStore();
    const b = client(bob, roomId, { store });
    await b.session.connect();
    b.session.close();
    const older = await buildKeyBundle(alice.identity, 1);
    const b2 = client(bob, roomId, { store });
    b2.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 0 ? { ...frame, bundle: b64u(older) } : frame);
    await b2.session.connect();
    expect(b2.errors[0]?.message).toContain("not the bundle the log entry commits to");
    expect(b2.session.bundleOf(alice.identity.id)?.createdAt).not.toBe(1);
  });
});

describe("hostile server: messages", () => {
  it("rejects a replayed message", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    await a.session.sendText("once");
    await until(() => b.messages.length === 1);
    const original = b.current().received.find((f) => f.t === "msg")!;
    b.current().deliver({ ...original, seq: original.seq + 50 });
    b.current().deliver(original);
    await until(() => b.rejected.length === 2);
    expect(b.rejected.map((r) => r.code)).toEqual(["replay", "replay"]);
    expect(texts(b)).toEqual(["once"]);
    // The session goes on.
    await a.session.sendText("twice");
    await until(() => b.messages.length === 2);
  });

  it("rejects a message with a forged sender", async () => {
    const [alice, bob, carol, mallory] = await Promise.all([person("alice"), person("bob"), person("carol"), person("mallory")]);
    const { admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const key = keyOf(a.session, a.session.epoch);

    // 1. Carol's real message, with the sender field rewritten to alice.
    const real = await sealMessage({ identity: carol.identity, roomKey: key, kind: 1, body: new TextEncoder().encode("from carol"), parent: new Uint8Array(16), logHead: a.session.logState.headHash });
    const relabeled = real.envelope.slice();
    relabeled.set(alice.identity.ed25519Pub, 22);
    b.current().deliver({ t: "msg", seq: 100, at: 0, env: b64u(relabeled) });

    // 2. A non-member who somehow holds the room key, signing as herself.
    const outsider = await sealMessage({ identity: mallory.identity, roomKey: key, kind: 1, body: new TextEncoder().encode("hi"), parent: new Uint8Array(16), logHead: a.session.logState.headHash });
    b.current().deliver({ t: "msg", seq: 101, at: 0, env: b64u(outsider.envelope) });

    await until(() => b.rejected.length === 2);
    expect(b.rejected.map((r) => r.code)).toEqual(["bad_signature", "not_current_member"]);
    expect(b.messages).toEqual([]);

    // Same outsider envelope in history (via sync) fails the §4.4 step 3 check instead.
    const b2 = client(bob, b.session.roomIdText);
    b2.tap.inbound = (frame, socket) => {
      if (frame.t === "synced") socket.deliver({ t: "msg", seq: 1, at: 0, env: b64u(outsider.envelope) });
      return frame;
    };
    await b2.session.connect();
    expect(b2.rejected.map((r) => r.code)).toEqual(["not_current_member"]);
    void c;
  });

  it("rejects an altered ciphertext", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    b.tap.inbound = (frame) => {
      if (frame.t !== "msg") return frame;
      const env = fromB64u(frame.env);
      env[120] ^= 1; // inside the ciphertext
      return { ...frame, env: b64u(env) };
    };
    await a.session.sendText("tampered");
    await until(() => b.rejected.length === 1);
    expect(b.rejected[0].code).toBe("bad_signature");
    b.tap.inbound = (frame) => (frame.t === "msg" ? { ...frame, env: "not base64!" } : frame);
    await a.session.sendText("garbled");
    await until(() => b.rejected.length === 2);
    expect(b.rejected[1].code).toBe("malformed");
  });

  it("rejects a pushed message on an old epoch after sync", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    // Bob writes in epoch 3; the server holds it back from carol.
    let held: Frame | null = null;
    c.tap.inbound = (frame) => {
      if (frame.t === "msg" && !held) {
        held = frame;
        return null;
      }
      return frame;
    };
    await b.session.sendText("epoch 3");
    await until(() => held);
    await a.session.rekey();
    await until(() => c.session.epoch === 4);
    // Now pushed after the rotation: a removed member could have written it with the old key.
    c.current().deliver(held!);
    await until(() => c.rejected.length === 1);
    expect(c.rejected[0]).toMatchObject({ code: "stale_epoch", claimedEpoch: 3 });
    expect(c.messages).toEqual([]);
    // The same envelope is fine as history (§4.4 cannot apply the rule there).
    const c2 = client(carol, c.session.roomIdText);
    await c2.session.connect();
    expect(texts(c2)).toEqual(["epoch 3"]);
  });

  it("a pushed message from a newer epoch triggers a resync, then is accepted", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    // The server withholds alice's REKEY from carol (pushes only).
    let withheld = 0;
    c.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 3 && withheld++ === 0 ? null : frame);
    let syncing = false;
    c.tap.outbound = (frame) => {
      if (frame.t === "sync") syncing = true;
      return frame;
    };
    await a.session.rekey();
    await settle();
    expect(c.session.epoch).toBe(3);
    c.tap.inbound = undefined;
    const m = await b.session.sendText("epoch 4");
    await until(() => c.messages.find((x) => x.id === m.id), "carol reads it after resyncing");
    expect(syncing).toBe(true);
    expect(c.rejected).toMatchObject([{ code: "future_epoch", claimedEpoch: 4 }]);
    expect(c.session.epoch).toBe(4);
  });

  it("rejects a pushed message while the room is rekey-pending", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    const key = keyOf(b.session, b.session.epoch);
    await b.session.appendEntry({ op: Op.LEAVE });
    await until(() => a.session.rekeyPending && c.session.rekeyPending);
    // Bob, gone, still holds the epoch key; a dishonest server relays his message.
    const late = await sealMessage({ identity: bob.identity, roomKey: key, kind: 1, body: new TextEncoder().encode("ghost"), parent: new Uint8Array(16), logHead: c.session.logState.headHash });
    c.current().deliver({ t: "msg", seq: 500, at: 0, env: b64u(late.envelope) });
    await until(() => c.rejected.length === 1);
    expect(c.rejected[0].code).toBe("rekey_pending");
  });
});
