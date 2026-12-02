import { beforeAll, describe, expect, it } from "vitest";
import {
  type RoomKey,
  type VerifiedKeyBundle,
  Op,
  generateRoomKey,
  importRoomKey,
  openMessage,
  rotateX25519,
  sealMessage,
  membersAtEpochStart,
  parseWrapRecord,
  unwrapRoomKey,
  withoutRaw,
  wrapContext,
  wrapRoomKeys,
  randomBytes,
} from "../src/index.js";
import { assertNonZeroShared } from "../src/wrap.js";
import * as node from "./vectors-node.ts";
import { type Person, TestRoom, newPerson, rejectsWith } from "./util.ts";

let alice: Person, bob: Person, carol: Person;
let room: TestRoom;
let key: RoomKey;
beforeAll(async () => {
  [alice, bob, carol] = await Promise.all([newPerson(), newPerson(), newPerson()]);
  room = await TestRoom.with(alice, bob, carol);
  key = room.keys.get(room.state.epoch)!;
});

const wrapTo = (recipient: Person, roomKey = key, signer = alice) =>
  wrapRoomKeys({ roomId: room.roomId, signer: signer.identity.ed25519Pub, items: [{ roomKey, recipient: recipient.bundle }] }).then((w) => w[0]);

const opts = (who: Person, overrides: Record<string, unknown> = {}) => ({
  identity: who.identity,
  roomId: room.roomId,
  signer: alice.identity.ed25519Pub,
  expectedEpoch: key.epoch,
  expectedCommit: key.commit,
  ...overrides,
});

describe("wrap records (§5.3)", () => {
  it("every member can open the wraps prepareEntry made, with context from the verified log", async () => {
    const prepared = await room.append(alice, Op.REKEY);
    const epoch = prepared.state.epoch;
    expect(prepared.wraps).toHaveLength(3);
    const recipients = prepared.wraps.map((w) => parseWrapRecord(w).recipient);
    expect(recipients.sort()).toEqual(membersAtEpochStart(prepared.state, epoch).sort());
    // One ephemeral key per entry.
    expect(new Set(prepared.wraps.map((w) => Buffer.from(parseWrapRecord(w).ephPub).toString("hex"))).size).toBe(1);

    for (const person of [alice, bob, carol]) {
      const wrap = prepared.wraps.find((w) => parseWrapRecord(w).recipient.every((b, i) => b === person.identity.ed25519Pub[i]))!;
      const ctx = wrapContext(prepared.state, prepared.state.seq, epoch);
      const k = await unwrapRoomKey(wrap, { identity: person.identity, roomId: room.roomId, expectedEpoch: epoch, ...ctx });
      expect(k.raw).toBeNull();
      expect(k.key.extractable).toBe(false);
      expect(k.commit).toEqual(prepared.roomKey!.commit);
    }
    key = prepared.roomKey!;
  });

  it("is opened by the independent node:crypto implementation, and opens node's records", async () => {
    // The X25519 private key of a generated identity is not extractable, so use node-side keys for this direction.
    const xPriv = randomBytes(32);
    const fakeBundle = { ...bob.bundle, x25519Pub: new Uint8Array(node.xPublicRaw(xPriv)) } as VerifiedKeyBundle;
    const [wrap] = await wrapRoomKeys({ roomId: room.roomId, signer: alice.identity.ed25519Pub, items: [{ roomKey: key, recipient: fakeBundle }] });
    const opened = node.openWrap(wrap, xPriv, room.roomId, alice.identity.ed25519Pub);
    expect(opened.keyEpoch).toBe(key.epoch);
    expect(new Uint8Array(opened.roomKey)).toEqual(key.raw);
  });

  it("keepRaw returns the bytes; withoutRaw drops them; both decrypt the same messages", async () => {
    const k = await unwrapRoomKey(await wrapTo(bob), { ...opts(bob), keepRaw: true });
    expect(k.raw).toEqual(key.raw);
    const sealed = await sealMessage({ identity: bob.identity, roomKey: withoutRaw(k), kind: 1, body: new Uint8Array(3), parent: new Uint8Array(16), logHead: room.state.headHash });
    const opened = await openMessage(sealed.envelope, {
      roomId: room.roomId, epoch: key.epoch, roomKey: key, allowedSenders: [bob.identity.ed25519Pub], isLogHeadAcceptable: () => true, isSeen: () => false,
    });
    expect(opened.body.length).toBe(3);
  });

  it("rejects a wrap opened by the wrong recipient", async () => {
    const wrap = await wrapTo(bob);
    await rejectsWith(unwrapRoomKey(wrap, opts(carol)), "wrong_recipient");
    // Carol rewrites the recipient field to herself: the key and AAD no longer match.
    const stolen = new Uint8Array(wrap);
    stolen.set(carol.identity.ed25519Pub, 0);
    await rejectsWith(unwrapRoomKey(stolen, opts(carol)), "decrypt_failed");
  });

  it("rejects a wrap whose key does not match the commitment", async () => {
    const rogue = await generateRoomKey(room.roomId, key.epoch);
    await rejectsWith(unwrapRoomKey(await wrapTo(bob, rogue), opts(bob)), "key_commit_mismatch");
    await rejectsWith(unwrapRoomKey(await wrapTo(bob, rogue), { ...opts(bob), keepRaw: true }), "key_commit_mismatch");
    await rejectsWith(importRoomKey({ roomId: room.roomId, epoch: key.epoch, raw: rogue.raw!, expectedCommit: key.commit }), "key_commit_mismatch");
  });

  it("rejects a wrong signer, wrong room, wrong or tampered epoch, and tampered ciphertext", async () => {
    const wrap = await wrapTo(bob);
    await rejectsWith(unwrapRoomKey(wrap, opts(bob, { signer: bob.identity.ed25519Pub })), "decrypt_failed");
    await rejectsWith(unwrapRoomKey(wrap, opts(bob, { roomId: randomBytes(16) })), "decrypt_failed");
    await rejectsWith(unwrapRoomKey(wrap, opts(bob, { expectedEpoch: key.epoch - 1 })), "wrong_epoch");
    const epochEdit = new Uint8Array(wrap);
    new DataView(epochEdit.buffer).setUint32(32, key.epoch - 1);
    await rejectsWith(unwrapRoomKey(epochEdit, opts(bob, { expectedEpoch: key.epoch - 1 })), "decrypt_failed");
    for (const offset of [40, 70, 100, 127]) {
      const t = new Uint8Array(wrap);
      t[offset] ^= 1;
      await expect(unwrapRoomKey(t, opts(bob))).rejects.toThrow();
    }
    await rejectsWith(unwrapRoomKey(wrap.subarray(0, 127), opts(bob)), "malformed");
  });

  it("rejects the all-zero shared secret on both sides", async () => {
    // Low-order X25519 points give a zero shared secret for every private key.
    const lowOrder = [new Uint8Array(32), Uint8Array.of(1, ...new Array(31).fill(0))];
    for (const point of lowOrder) {
      const evil = { ...bob.bundle, x25519Pub: point } as VerifiedKeyBundle;
      await rejectsWith(
        wrapRoomKeys({ roomId: room.roomId, signer: alice.identity.ed25519Pub, items: [{ roomKey: key, recipient: evil }] }),
        "bad_key_agreement",
      );
      const wrap = new Uint8Array(await wrapTo(bob));
      wrap.set(point, 36); // eph_pub
      await rejectsWith(unwrapRoomKey(wrap, opts(bob)), "bad_key_agreement");
    }
    // The explicit check, independent of whether WebCrypto throws first.
    await rejectsWith(() => assertNonZeroShared(new Uint8Array(32)), "bad_key_agreement");
    expect(() => assertNonZeroShared(Uint8Array.of(...new Array(31).fill(0), 1))).not.toThrow();
  });

  it("after an X25519 rotation, keys wrapped to the old key still open", async () => {
    const wrap = await wrapTo(bob);
    const rotated = await rotateX25519(bob.identity);
    expect(rotated.identity.x25519.pub).not.toEqual(bob.identity.x25519.pub);
    const k = await unwrapRoomKey(wrap, opts(bob, { identity: rotated.identity }));
    expect(k.commit).toEqual(key.commit);
  });

  it("history on ADD (§6.4): old keys reach the new member, checked against their own epochs", async () => {
    const r = await TestRoom.with(alice, bob);
    const history = [r.keys.get(1)!, r.keys.get(2)!];
    const prepared = await r.append(alice, Op.ADD, { subject: carol, role: 1, history });
    const mine = prepared.wraps.filter((w) => parseWrapRecord(w).recipient.every((b, i) => b === carol.identity.ed25519Pub[i]));
    expect(mine.map((w) => parseWrapRecord(w).keyEpoch).sort()).toEqual([1, 2, 3]);
    for (const w of mine) {
      const epoch = parseWrapRecord(w).keyEpoch;
      const ctx = wrapContext(r.state, r.state.seq, epoch);
      const k = await unwrapRoomKey(w, { identity: carol.identity, roomId: r.roomId, expectedEpoch: epoch, ...ctx });
      expect(k.commit).toEqual(r.keys.get(epoch)!.commit);
    }
    // Only ADD may carry history; a REKEY's wraps are for its own epoch only.
    const rekey = await r.append(bob, Op.REKEY);
    await rejectsWith(() => wrapContext(r.state, rekey.state.seq, 2), "wrong_epoch");
    await rejectsWith(() => wrapContext(r.state, 0, 2), "wrong_epoch");
  });

  it("prepareEntry refuses to wrap without a verified bundle for every member", async () => {
    const r = await TestRoom.with(alice, bob);
    r.bundles.delete(Buffer.from(bob.identity.ed25519Pub).toString("base64url"));
    await expect(r.append(alice, Op.REKEY)).rejects.toThrow(/no verified key bundle/);
  });
});
