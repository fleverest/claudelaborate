/**
 * Each message names the log head its sender had verified (SPEC §4.1, §4.4).
 * These tests cover what a receiver does with that, and that only frames
 * marked as the answer to the client's own sync are treated as history.
 */
import { b64u, Kind, type RoomKey, sealMessage } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { type Client, person, type Person, roomWith, settle, texts, until } from "./harness.js";

const keyOf = async (c: Client, epoch: number): Promise<RoomKey> =>
  (await c.store.getRoomKeys()).find((key) => key.epoch === epoch)!;

async function seal(who: Person, roomKey: RoomKey, logHead: Uint8Array, text: string): Promise<string> {
  const { envelope } = await sealMessage({
    identity: who.identity,
    roomKey,
    kind: Kind.TEXT,
    body: new TextEncoder().encode(text),
    parent: new Uint8Array(16),
    logHead,
  });
  return b64u(envelope);
}

describe("the log head a message names", () => {
  it("is the sender's verified head, and receivers accept it", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    await a.session.sendText("hello");
    await until(() => texts(b).includes("hello"));
    expect(b.rejected).toEqual([]);
  });

  it("from a log this client has never seen is refused, and the client says the log is suspect", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    // Alice, as if on a fork: a valid message under the real key, naming a head bob's log does not contain.
    const env = await seal(alice, await keyOf(a, 2), crypto.getRandomValues(new Uint8Array(32)), "from a fork");
    b.current().deliver({ t: "msg", seq: 900, at: 0, env });
    await until(() => b.errors.some((error) => error.code === "log_suspect"));
    expect(b.rejected.map((r) => r.code)).toEqual(["unknown_log_head", "unknown_log_head"]); // before and after the resync
    expect(texts(b)).toEqual([]);
    // The session carries on.
    await a.session.sendText("still here");
    await until(() => texts(b).includes("still here"));
  });

  it("that is older than the receiver's own head is refused when pushed live", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const before = a.session.logState.headHash; // head at seq 1
    // A role change: same epoch, same key, new log head.
    await a.session.appendEntry({ op: 6, subject: bob.identity.ed25519Pub, role: 2 });
    await until(() => b.session.logState.seq === 2);
    // A message written by someone who had not seen that entry.
    b.current().deliver({ t: "msg", seq: 901, at: 0, env: await seal(alice, await keyOf(a, 2), before, "behind") });
    await until(() => b.rejected.length === 1);
    expect(b.rejected[0].code).toBe("stale_log_head");
    void carol;
  });

  it("makes a sender who is behind catch up before its message is accepted", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    // Bob does not hear of the role change, so his next message names the old head.
    b.tap.inbound = (frame) => (frame.t === "log" && frame.sync === undefined ? null : frame);
    await a.session.appendEntry({ op: 6, subject: bob.identity.ed25519Pub, role: 2 });
    await settle();
    expect(b.session.logState.seq).toBe(1);
    // The server refuses it (stale_log); bob resyncs, re-seals on the new head, and it goes through.
    const sent = await b.session.sendText("caught up");
    expect(b.session.logState.seq).toBe(2);
    await until(() => texts(a).includes("caught up"));
    expect(sent.epoch).toBe(2);
    expect(a.rejected).toEqual([]);
  });
});

describe("replayed history and live pushes", () => {
  it("a message slipped in during a sync without the sync's mark is judged as live", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const oldKey = await keyOf(a, 2);
    const oldHead = a.session.logState.headHash;
    await a.session.addMember(carol.bundle); // epoch 3
    await until(() => b.session.epoch === 3);

    // A message under the old epoch's key, as a removed member could write it,
    // delivered while bob is syncing: once unmarked, once marked as replay.
    const unmarked = await seal(alice, oldKey, oldHead, "unmarked");
    const marked = await seal(alice, oldKey, oldHead, "marked");
    b.tap.inbound = (frame) =>
      frame.t === "synced"
        ? [{ t: "msg", seq: 903, at: 0, env: unmarked }, { t: "msg", seq: 902, at: 0, env: marked, sync: frame.sync }, frame]
        : frame;
    await b.session.resync();
    await until(() => b.rejected.length === 1);
    // The unmarked one is a live push and is too old to be one.
    expect(b.rejected[0]).toMatchObject({ seq: 903, code: "stale_epoch" });
    // The marked one is taken as history. A server can always do this (SPEC §11); it cannot do it silently mid-conversation.
    expect(texts(b)).toEqual(["marked"]);
    expect(b.messages[0].history).toBe(true);
  });
});
