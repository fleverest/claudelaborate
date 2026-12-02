import { Op, Role } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { MemoryStore, newRoomId, type SessionState } from "../../src/index.js";
import { client, person, roomWith, settle, texts, until } from "./harness";

describe("creating and joining", () => {
  it("creates a room: GENESIS, epoch 1, the creator is the only admin", async () => {
    const alice = await person("alice");
    const a = client(alice, newRoomId());
    await a.session.create();
    expect(a.session.state).toBe("ready");
    expect(a.session.epoch).toBe(1);
    expect([...a.session.members]).toEqual([[alice.identity.id, Role.ADMIN]]);
    expect(a.session.availableEpochs).toEqual([1]);
    expect(a.membership.map((m) => m.op)).toEqual(["GENESIS"]);
    expect(a.store.getPinnedHead()?.seq).toBe(0);
    await a.session.sendText("hello");
    expect(texts(a)).toEqual(["hello"]);
  });

  it("refuses to join a room with no log", async () => {
    const alice = await person("alice");
    const roomId = newRoomId();
    const a = client(alice, roomId);
    await expect(a.session.connect()).rejects.toMatchObject({ code: "no_room" });
    expect(a.session.state).toBe("failed");

    // The failed join claimed nothing: someone else can still create the room.
    const bob = await person("bob");
    const b = client(bob, roomId);
    await b.session.create();
    expect(b.session.state).toBe("ready");
  });

  it("a non-member is refused", async () => {
    const [alice, eve] = await Promise.all([person("alice"), person("eve")]);
    const { roomId } = await roomWith(alice);
    const e = client(eve, roomId);
    await expect(e.session.connect()).rejects.toMatchObject({ code: "not_member" });
    expect(e.session.state).toBe("failed");
  });

  it("an added member reads history they were given keys for and not the rest", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const roomId = newRoomId();
    const a = client(alice, roomId);
    await a.session.create();
    await a.session.sendText("epoch 1, before bob");

    // Bob is added without history: he cannot read epoch 1.
    const added = await a.session.addMember(bob.bundle);
    expect(added).toMatchObject({ seq: 1, epoch: 2, member: bob.identity.id });
    await a.session.sendText("epoch 2, after bob");

    const b = client(bob, roomId);
    await b.session.connect();
    expect(b.session.epoch).toBe(2);
    expect(b.session.availableEpochs).toEqual([2]);
    expect(texts(b)).toEqual(["epoch 2, after bob"]);
    expect(b.rejected).toMatchObject([{ code: "no_key", claimedEpoch: 1 }]);
    // The first message bob can read names a parent he has (as ciphertext) but cannot read: not "missing".
    expect(b.messages[0].parentMissing).toBe(false);

    // Carol is added with history: she reads everything.
    await a.session.addMember(carol.bundle, { shareHistory: true, expectedId: carol.identity.id });
    const c = client(carol, roomId);
    await c.session.connect();
    expect(c.session.availableEpochs).toEqual([1, 2, 3]);
    expect(texts(c)).toEqual(["epoch 1, before bob", "epoch 2, after bob"]);
    expect(c.rejected).toEqual([]);
    expect(c.messages.every((m) => m.history && !m.parentMissing)).toBe(true);

    // Bob, live, learns about carol and the new epoch.
    await until(() => b.session.epoch === 3, "bob at epoch 3");
    expect(b.session.members.get(carol.identity.id)).toBe(Role.MEMBER);
    expect(b.session.bundleOf(carol.identity.id)).toBeDefined();
  });

  it("refuses an ADD bundle for a different identity than expected", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a } = await roomWith(alice);
    await expect(a.session.addMember(bob.bundle, { expectedId: carol.identity.id })).rejects.toMatchObject({ code: "bad_argument" });
    const tampered = bob.bundle.slice();
    tampered[40] ^= 1;
    await expect(a.session.addMember(tampered)).rejects.toMatchObject({ code: "bad_signature" });
  });

  it("only admins can add", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { others: [b] } = await roomWith(alice, [bob]);
    await expect(b.session.addMember(carol.bundle)).rejects.toMatchObject({ code: "not_admin" });
  });
});

describe("messaging", () => {
  it("two members exchange messages, with parents and kinds", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const m1 = await a.session.sendText("hi bob");
    const got1 = await until(() => b.messages.find((m) => m.text === "hi bob"));
    expect(got1).toMatchObject({ sender: alice.identity.id, own: false, history: false, parent: null, epoch: 2 });

    const m2 = await b.session.sendJson({ ping: 1 });
    expect(m2.parent).toBe(m1.id);
    const got2 = await until(() => a.messages.find((m) => m.id === m2.id));
    expect(got2).toMatchObject({ kind: 2, text: '{"ping":1}', sender: bob.identity.id, parent: m1.id, parentMissing: false });

    // An unknown kind is delivered as unsupported, not dropped.
    await a.session.sendPayload(0x7f, new Uint8Array([1, 2, 3]));
    const odd = await until(() => b.messages.find((m) => m.kind === 0x7f));
    expect(odd).toMatchObject({ supported: false, text: null });
    expect([...odd.body]).toEqual([1, 2, 3]);
  });

  it("flags a parent the client does not have", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    // The server withholds alice's first message from bob.
    let dropped = false;
    b.tap.inbound = (frame) => {
      if (frame.t === "msg" && !dropped) {
        dropped = true;
        return null;
      }
      return frame;
    };
    const first = await a.session.sendText("withheld");
    await a.session.sendText("names the withheld one");
    const second = await until(() => b.messages.find((m) => m.text === "names the withheld one"));
    expect(second.parent).toBe(first.id);
    expect(second.parentMissing).toBe(true);
  });

  it("pages through long history", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const roomId = newRoomId();
    const a = client(alice, roomId);
    await a.session.create();
    await a.session.addMember(bob.bundle);
    for (let i = 0; i < 12; i++) await a.session.sendText(`m${i}`);
    const b = client(bob, roomId, { pageSize: 5 });
    const syncs: number[] = [];
    b.tap.outbound = (frame) => {
      if (frame.t === "sync") syncs.push(frame.msg_after);
      return frame;
    };
    await b.session.connect();
    expect(texts(b)).toEqual(Array.from({ length: 12 }, (_, i) => `m${i}`));
    expect(syncs).toEqual([0, 5, 10]);
  });

  it("retries a send after stale_epoch, by resyncing the log", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    // The server does not push alice's REKEY to bob, so bob still believes epoch 2 is current.
    b.tap.inbound = (frame) => (frame.t === "log" && frame.seq === 2 ? null : frame);
    await a.session.rekey();
    await settle();
    expect(b.session.epoch).toBe(2);
    b.tap.inbound = undefined;
    const sent = await b.session.sendText("after a rekey I missed");
    expect(sent.epoch).toBe(3);
    expect(b.session.epoch).toBe(3);
    await until(() => a.messages.find((m) => m.id === sent.id));
  });

  it("appends REKEY before sending when the room is rekey-pending (another member left)", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    await b.session.appendEntry({ op: Op.LEAVE });
    expect(b.session.state).toBe("removed");
    await until(() => a.session.rekeyPending, "alice sees rekey-pending");
    expect(a.session.members.has(bob.identity.id)).toBe(false);
    const sent = await a.session.sendText("after bob left");
    expect(sent.epoch).toBe(3);
    expect(a.membership.map((m) => m.op).slice(-2)).toEqual(["LEAVE", "REKEY"]);
    expect(a.session.rekeyPending).toBe(false);
  });

  it("resolves concurrent appends with log_conflict retries", async () => {
    const [alice, bob, carol, dave] = await Promise.all([person("alice"), person("bob"), person("carol"), person("dave")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    await a.session.appendEntry({ op: Op.SET_ROLE, subject: bob.identity.ed25519Pub, role: Role.ADMIN });
    await until(() => b.session.members.get(bob.identity.id) === Role.ADMIN, "bob is admin");
    const conflicts: string[] = [];
    for (const c of [a, b]) {
      c.tap.inbound = (frame) => {
        if (frame.t === "error") conflicts.push(frame.code);
        return frame;
      };
    }
    // Both admins add someone at once; one of them must hit log_conflict and retry.
    const [r1, r2] = await Promise.all([a.session.addMember(carol.bundle), b.session.addMember(dave.bundle)]);
    expect(new Set([r1.seq, r2.seq])).toEqual(new Set([3, 4]));
    expect(conflicts).toContain("log_conflict");
    await until(() => a.session.epoch === 4 && b.session.epoch === 4, "both at epoch 4");
    expect(a.session.logState.headHash).toEqual(b.session.logState.headHash);
    expect(a.session.members.size).toBe(4);
    // Everyone can still talk.
    const sent = await b.session.sendText("after the race");
    await until(() => a.messages.find((m) => m.id === sent.id));
  });

  it("serializes concurrent sends from one session", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const sent = await Promise.all(Array.from({ length: 5 }, (_, i) => a.session.sendText(`c${i}`)));
    // Each names the previous one as parent: they were sealed one at a time.
    for (let i = 1; i < sent.length; i++) expect(sent[i].parent).toBe(sent[i - 1].id);
    await until(() => b.messages.length === 5);
    expect(b.messages.every((m) => !m.parentMissing)).toBe(true);
  });
});

describe("membership changes made by others", () => {
  it("processes SET_ROLE, REMOVE (others and self) and REKEY", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    await a.session.appendEntry({ op: Op.SET_ROLE, subject: carol.identity.ed25519Pub, role: Role.ADMIN });
    await until(() => b.session.members.get(carol.identity.id) === Role.ADMIN);
    expect(b.session.epoch).toBe(3); // SET_ROLE does not rotate

    // Carol (now an admin) removes bob; the session code path is the same as ADD's rotation.
    const states: SessionState[] = [];
    b.session.on("state", (s) => states.push(s));
    await c.session.appendEntry({ op: Op.REMOVE, subject: bob.identity.ed25519Pub });
    await until(() => b.session.state === "removed", "bob removed");
    expect(b.session.error?.code).toBe("removed");
    expect(states).toEqual(["removed"]);
    await until(() => a.session.epoch === 4);
    expect(a.session.members.has(bob.identity.id)).toBe(false);
    expect(a.session.availableEpochs).toContain(4);

    // Bob's session refuses to do anything more.
    await expect(b.session.sendText("still here?")).rejects.toMatchObject({ code: "removed" });

    // REKEY by a plain member is processed by the others.
    await c.session.rekey();
    await until(() => a.session.epoch === 5);
    const m = await a.session.sendText("epoch 5");
    await until(() => c.messages.find((x) => x.id === m.id));
  });
});

describe("persistence and reconnects", () => {
  it("restarts from a persisted store without re-delivering or losing messages", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { roomId, admin: a, others: [b] } = await roomWith(alice, [bob]);
    await a.session.sendText("one");
    await until(() => b.messages.length === 1);
    const store = b.store;
    b.session.close();
    expect(b.session.state).toBe("closed");

    await a.session.sendText("two (while bob is away)");
    await a.session.rekey();
    await a.session.sendText("three (new epoch)");

    const b2 = client(bob, roomId, { store });
    const syncs: unknown[] = [];
    b2.tap.outbound = (frame) => {
      if (frame.t === "sync") syncs.push(frame.msg_after);
      return frame;
    };
    await b2.session.connect();
    expect(syncs[0]).toBe(1); // resumed after the last message seen
    expect(texts(b2)).toEqual(["two (while bob is away)", "three (new epoch)"]);
    expect(b2.session.availableEpochs).toEqual([2, 3]);
    expect(store.getPinnedHead()?.seq).toBe(2);
    const reply = await b2.session.sendText("back");
    expect(reply.parent).toBe(b2.messages[1].id);
    await until(() => a.messages.find((m) => m.id === reply.id));

    // The replay guard survives a restart: a message read before is rejected when pushed again.
    const three = b2.current().received.filter((f) => f.t === "msg").at(-1)!;
    b2.session.close();
    const b3 = client(bob, roomId, { store });
    await b3.session.connect();
    expect(b3.messages).toEqual([]);
    b3.current().deliver({ ...three, seq: 999 });
    await until(() => b3.rejected.length === 1);
    expect(b3.rejected[0]).toMatchObject({ code: "replay", claimedEpoch: 3 });
  });

  it("reconnects after a dropped socket and catches up", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const states: SessionState[] = [];
    b.session.on("state", (s) => states.push(s));
    b.current().kill();
    await until(() => b.session.state !== "ready", "bob notices the drop");
    await a.session.sendText("sent while bob was reconnecting");
    await until(() => b.session.state === "ready", "bob reconnected");
    await until(() => b.messages.find((m) => m.text === "sent while bob was reconnecting"));
    expect(states).toEqual(["reconnecting", "ready"]);
    expect(b.tap.sockets.length).toBe(2);
    const sent = await b.session.sendText("bob again");
    await until(() => a.messages.find((m) => m.id === sent.id));
  });

  it("a send issued while disconnected waits for the reconnect", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    b.current().kill();
    const sent = await b.session.sendText("queued");
    await until(() => a.messages.find((m) => m.id === sent.id));
    expect(b.messages.filter((m) => m.text === "queued")).toHaveLength(1);
  });

  it("keeps keys of every epoch across restarts (stored as CryptoKeys or raw)", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const roomId = newRoomId();
    const store = new MemoryStore();
    const a = client(alice, roomId, { store, keepRawKeys: false });
    await a.session.create();
    await a.session.sendText("e1");
    await a.session.addMember(bob.bundle);
    await a.session.sendText("e2");
    a.session.close();
    expect(store.getRoomKeys().every((k) => k.raw === null)).toBe(true);
    // A fresh session reading the whole history from seq 0 with the stored keys.
    const fresh = new MemoryStore();
    for (const key of store.getRoomKeys()) fresh.putRoomKey(key);
    const a2 = client(alice, roomId, { store: fresh });
    await a2.session.connect();
    expect(texts(a2)).toEqual(["e1", "e2"]);
  });
});
