import { beforeAll, describe, expect, it } from "vitest";
import {
  type Bytes,
  type Identity,
  type OpenExpectations,
  type RoomKey,
  Kind,
  Op,
  concat,
  decodePayload,
  deriveMessageKey,
  encodePayload,
  membersAtEpochStart,
  openMessage,
  randomBytes,
  sealMessage,
  seqOfEntry,
  SIG_CONTEXT,
} from "../src/index.js";
import * as node from "./vectors-node.ts";
import { type Person, TestRoom, newPerson, rejectsWith } from "./util.ts";

const ZERO16 = new Uint8Array(16);
const text = (s: string) => new TextEncoder().encode(s);

/** Builds an envelope by hand so tests can break one thing at a time. */
async function craft(options: {
  signer: Identity;
  roomKey: RoomKey;
  payload: Uint8Array;
  sender?: Uint8Array;
  roomId?: Uint8Array;
  epoch?: number;
  /** The key whose message key encrypts; defaults to the header's sender. */
  keyOwner?: Uint8Array;
  noContext?: boolean;
  logHead?: Uint8Array;
}): Promise<Bytes> {
  const sender = options.sender ?? options.signer.ed25519Pub;
  const epoch = new Uint8Array(4);
  new DataView(epoch.buffer).setUint32(0, options.epoch ?? options.roomKey.epoch);
  const sentAt = new Uint8Array(8);
  new DataView(sentAt.buffer).setBigUint64(0, BigInt(Date.now()));
  const nonce = randomBytes(12);
  const header = concat(Uint8Array.of(1, 1), options.roomId ?? options.roomKey.roomId, epoch, sender, sentAt, options.logHead ?? room.state.headHash, nonce);
  const key = await deriveMessageKey(options.roomKey, options.keyOwner ?? sender);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: header }, key, options.payload));
  const signed = concat(header, ct);
  const toSign = options.noContext ? signed : concat(SIG_CONTEXT, signed);
  return concat(signed, new Uint8Array(await crypto.subtle.sign("Ed25519", options.signer.signingKey, toSign)));
}

/** Re-signs `env` (after tampering) with `signer`. */
async function resign(env: Uint8Array, signer: Identity): Promise<Bytes> {
  const signed = env.slice(0, env.length - 64);
  return concat(signed, new Uint8Array(await crypto.subtle.sign("Ed25519", signer.signingKey, concat(SIG_CONTEXT, signed))));
}

const flip = (bytes: Uint8Array, index: number): Bytes => {
  const out = new Uint8Array(bytes);
  out[index] ^= 0x01;
  return out;
};

let alice: Person, bob: Person, carol: Person, mallory: Person;
let room: TestRoom;
let key: RoomKey; // current epoch's key

beforeAll(async () => {
  [alice, bob, carol, mallory] = await Promise.all([newPerson(), newPerson(), newPerson(), newPerson()]);
  room = await TestRoom.with(alice, bob, carol);
  key = room.keys.get(room.state.epoch)!;
});

const expectFor = (overrides: Partial<OpenExpectations> = {}): OpenExpectations => ({
  roomId: room.roomId,
  epoch: room.state.epoch,
  roomKey: key,
  allowedSenders: membersAtEpochStart(room.state, room.state.epoch),
  isLogHeadAcceptable: (head) => seqOfEntry(room.state, head) === room.state.seq,
  isSeen: () => false,
  ...overrides,
});

describe("payload (§4.2)", () => {
  it("pads to a multiple of 64 with zeros, minimally", () => {
    for (const len of [0, 1, 42, 43, 44, 100, 60_000]) {
      const p = encodePayload({ kind: Kind.TEXT, parent: ZERO16, body: new Uint8Array(len).fill(0x61) });
      expect(p.length % 64).toBe(0);
      expect(p.length - (21 + len)).toBeLessThan(64);
      expect(decodePayload(p).body.length).toBe(len);
    }
    expect(encodePayload({ kind: 1, parent: ZERO16, body: new Uint8Array(43) }).length).toBe(64);
    expect(encodePayload({ kind: 1, parent: ZERO16, body: new Uint8Array(44) }).length).toBe(128);
  });

  it("rejects bodies over 60,000 bytes", () => {
    expect(() => encodePayload({ kind: 1, parent: ZERO16, body: new Uint8Array(60_001) })).toThrow(/too_large/);
  });

  it("rejects non-zero padding, excess padding, bad lengths and invalid UTF-8", async () => {
    const good = encodePayload({ kind: 1, parent: ZERO16, body: text("hi") });
    const dirty = new Uint8Array(good);
    dirty[63] = 1;
    await rejectsWith(() => decodePayload(dirty), "bad_padding");
    await rejectsWith(() => decodePayload(concat(good, new Uint8Array(64))), "bad_padding");
    await rejectsWith(() => decodePayload(good.subarray(0, 63)), "bad_payload");
    const long = new Uint8Array(good);
    new DataView(long.buffer).setUint32(17, 44);
    await rejectsWith(() => decodePayload(long), "bad_payload");
    const huge = new Uint8Array(60_032);
    new DataView(huge.buffer).setUint32(17, 60_001);
    await rejectsWith(() => decodePayload(huge), "bad_payload");
    await rejectsWith(() => decodePayload(encodePayload({ kind: 1, parent: ZERO16, body: Uint8Array.of(0xff, 0xfe) })), "bad_payload");
    // Unknown kinds are returned, not dropped, and their bodies are not interpreted.
    expect(decodePayload(encodePayload({ kind: 0x7f, parent: ZERO16, body: Uint8Array.of(0xff) })).kind).toBe(0x7f);
  });
});

describe("seal and open (§4)", () => {
  it("round-trips, and the independent node:crypto implementation opens what we seal", async () => {
    const parent = randomBytes(16);
    const sealed = await sealMessage({ identity: bob.identity, roomKey: key, kind: Kind.TEXT, body: text("hello ☃"), parent, logHead: room.state.headHash });
    const opened = await openMessage(sealed.envelope, expectFor());
    expect(new TextDecoder().decode(opened.body)).toBe("hello ☃");
    expect(opened.parent).toEqual(parent);
    expect(opened.msgId).toEqual(sealed.msgId);
    expect(opened.sender).toEqual(bob.identity.ed25519Pub);
    expect(sealed.envelope.length).toBe(106 + 64 + 16 + 64);
    expect(opened.logHead).toEqual(room.state.headHash);
    expect(new Uint8Array(viaNodeHead(sealed.envelope))).toEqual(room.state.headHash);

    const viaNode = node.openEnvelope(sealed.envelope, key.raw!);
    expect(new TextDecoder().decode(viaNode.body)).toBe("hello ☃");
    expect(viaNode.padding.every((b) => b === 0)).toBe(true);
    expect(new Uint8Array(viaNode.msgId)).toEqual(sealed.msgId);
  });

  it("opens the largest message", async () => {
    const sealed = await sealMessage({ identity: bob.identity, roomKey: key, kind: Kind.JSON, body: new Uint8Array(60_000).fill(0x20), parent: ZERO16, logHead: room.state.headHash });
    expect(sealed.envelope.length).toBeLessThanOrEqual(65_536);
    expect((await openMessage(sealed.envelope, expectFor())).body.length).toBe(60_000);
  });

  it("requires every expectation (a JavaScript caller cannot omit one)", async () => {
    const { envelope } = await sealMessage({ identity: bob.identity, roomKey: key, kind: 1, body: text("x"), parent: ZERO16, logHead: room.state.headHash });
    for (const missing of ["roomId", "epoch", "roomKey", "allowedSenders", "isLogHeadAcceptable", "isSeen"] as const) {
      const partial = { ...expectFor() } as Partial<OpenExpectations>;
      delete partial[missing];
      await expect(openMessage(envelope, partial as OpenExpectations)).rejects.toThrow(TypeError);
    }
  });

  describe("rejects", () => {
    const seal = (who: Person = bob) => sealMessage({ identity: who.identity, roomKey: key, kind: 1, body: text("x"), parent: ZERO16, logHead: room.state.headHash }).then((s) => s.envelope);

    it("tampered ciphertext (not re-signed: signature fails)", async () => {
      const env = await seal();
      await rejectsWith(openMessage(flip(env, 120), expectFor()), "bad_signature");
    });

    it("tampered ciphertext re-signed by the sender (decryption fails)", async () => {
      const env = await seal();
      await rejectsWith(openMessage(await resign(flip(env, 120), bob.identity), expectFor()), "decrypt_failed");
    });

    it("tampered signature", async () => {
      const env = await seal();
      await rejectsWith(openMessage(flip(env, env.length - 1), expectFor()), "bad_signature");
    });

    it("tampered header fields: sent_at and nonce, signed or re-signed", async () => {
      const env = await seal();
      for (const offset of [54, 61, 94, 105]) {
        await rejectsWith(openMessage(flip(env, offset), expectFor()), "bad_signature");
        await rejectsWith(openMessage(await resign(flip(env, offset), bob.identity), expectFor()), "decrypt_failed");
      }
    });

    it("tampered version and type", async () => {
      const env = await seal();
      await rejectsWith(openMessage(flip(env, 0), expectFor()), "malformed");
      await rejectsWith(openMessage(flip(env, 1), expectFor()), "malformed");
    });

    it("wrong length: truncated, too short, too long", async () => {
      const env = await seal();
      const long = await sealMessage({ identity: bob.identity, roomKey: key, kind: 1, body: new Uint8Array(500), parent: ZERO16, logHead: room.state.headHash });
      await rejectsWith(openMessage(long.envelope.subarray(0, long.envelope.length - 1), expectFor()), "bad_signature");
      await rejectsWith(openMessage(concat(long.envelope, new Uint8Array(1)), expectFor()), "bad_signature");
      await rejectsWith(openMessage(env.subarray(0, 249), expectFor()), "malformed");
      await rejectsWith(openMessage(new Uint8Array(65_537), expectFor()), "malformed");
    });

    it("wrong room ID: the envelope's room is not the expected room", async () => {
      const env = await seal();
      const other = await TestRoom.with(alice, bob);
      const otherKey = other.keys.get(other.state.epoch)!;
      await rejectsWith(openMessage(env, { ...expectFor(), roomId: other.roomId, roomKey: otherKey, epoch: otherKey.epoch }), "wrong_room");
      // Header room_id rewritten and re-signed by the sender.
      const moved = new Uint8Array(env);
      moved.set(other.roomId, 2);
      await rejectsWith(openMessage(await resign(moved, bob.identity), expectFor()), "wrong_room");
      // A key for another room never pairs with this room.
      await rejectsWith(openMessage(env, { ...expectFor(), roomKey: otherKey }), "wrong_room");
    });

    it("wrong epoch: header epoch differs from the expected epoch", async () => {
      const env = await seal();
      const oldKey = room.keys.get(1)!;
      await rejectsWith(openMessage(env, { ...expectFor(), epoch: 1, roomKey: oldKey, allowedSenders: membersAtEpochStart(room.state, 1) }), "wrong_epoch");
      await rejectsWith(openMessage(env, { ...expectFor(), roomKey: oldKey }), "wrong_epoch");
      // Epoch field rewritten and re-signed: still not the expected epoch.
      const moved = new Uint8Array(env);
      new DataView(moved.buffer).setUint32(18, key.epoch + 1);
      await rejectsWith(openMessage(await resign(moved, bob.identity), expectFor()), "wrong_epoch");
      // An old-epoch envelope opened as the current epoch.
      const old = await sealMessage({ identity: alice.identity, roomKey: oldKey, kind: 1, body: text("x"), parent: ZERO16, logHead: room.state.headHash });
      await rejectsWith(openMessage(old.envelope, expectFor()), "wrong_epoch");
    });

    it("forged sender: header names alice, signed by bob", async () => {
      const env = await craft({ signer: bob.identity, sender: alice.identity.ed25519Pub, roomKey: key, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("I am alice") }) });
      await rejectsWith(openMessage(env, expectFor()), "bad_signature");
    });

    it("forged sender: signed and named by someone who is not a member", async () => {
      // Mallory holds the room key (e.g. leaked) but is not in the log.
      const env = await craft({ signer: mallory.identity, roomKey: key, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("hi") }) });
      await rejectsWith(openMessage(env, expectFor()), "sender_not_allowed");
    });

    it("forged sender: header names bob but ciphertext is under carol's message key, signed by bob", async () => {
      const env = await craft({ signer: bob.identity, keyOwner: carol.identity.ed25519Pub, roomKey: key, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("hi") }) });
      await rejectsWith(openMessage(env, expectFor()), "decrypt_failed");
    });

    it("a removed member's message in the new epoch", async () => {
      const r = await TestRoom.with(alice, bob, carol);
      await r.append(alice, Op.REMOVE, { subject: carol });
      const k = r.keys.get(r.state.epoch)!;
      const env = await craft({ signer: carol.identity, roomKey: k, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("still here") }) });
      await rejectsWith(
        openMessage(env, { roomId: r.roomId, epoch: k.epoch, roomKey: k, allowedSenders: membersAtEpochStart(r.state, k.epoch), isLogHeadAcceptable: () => true, isSeen: () => false }),
        "sender_not_allowed",
      );
    });

    it("an empty allowed-sender set rejects everyone", async () => {
      await rejectsWith(openMessage(await seal(), expectFor({ allowedSenders: [] })), "sender_not_allowed");
    });

    it("a signature made without the context prefix", async () => {
      const env = await craft({ signer: bob.identity, roomKey: key, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("hi") }), noContext: true });
      await rejectsWith(openMessage(env, expectFor()), "bad_signature");
    });

    it("non-zero padding", async () => {
      const payload = encodePayload({ kind: 1, parent: ZERO16, body: text("hi") });
      payload[payload.length - 1] = 0x80;
      const env = await craft({ signer: bob.identity, roomKey: key, payload });
      await rejectsWith(openMessage(env, expectFor()), "bad_padding");
    });

    it("a log head the receiver does not accept: another log, an older entry, or a tampered one", async () => {
      const env = await seal();
      // The receiver decides; anything but exactly true is a refusal.
      await rejectsWith(openMessage(env, expectFor({ isLogHeadAcceptable: () => false })), "wrong_log_head");
      await rejectsWith(openMessage(env, expectFor({ isLogHeadAcceptable: (() => undefined) as unknown as () => boolean })), "wrong_log_head");
      // A sender on a different log (a fork) names a head this log does not contain.
      const forked = await craft({ signer: bob.identity, roomKey: key, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("hi") }), logHead: randomBytes(32) });
      await rejectsWith(openMessage(forked, expectFor()), "wrong_log_head");
      // A sender who had not yet seen the newest entry names an older head.
      const stale = await craft({ signer: bob.identity, roomKey: key, payload: encodePayload({ kind: 1, parent: ZERO16, body: text("hi") }), logHead: room.state.hashes[0] });
      await rejectsWith(openMessage(stale, expectFor()), "wrong_log_head");
      // The head is covered by the signature and by the associated data.
      await rejectsWith(openMessage(flip(env, 62), expectFor({ isLogHeadAcceptable: () => true })), "bad_signature");
      await rejectsWith(openMessage(await resign(flip(env, 62), bob.identity), expectFor({ isLogHeadAcceptable: () => true })), "decrypt_failed");
    });

    it("replays, and treats a non-boolean isSeen answer as seen", async () => {
      const env = await seal();
      await rejectsWith(openMessage(env, expectFor({ isSeen: () => true })), "replay");
      await rejectsWith(openMessage(env, expectFor({ isSeen: async () => true })), "replay");
      await rejectsWith(openMessage(env, expectFor({ isSeen: (() => undefined) as unknown as () => boolean })), "replay");
    });
  });
});

function viaNodeHead(envelope: Uint8Array): Uint8Array {
  return node.openEnvelope(envelope, key.raw!).logHead;
}
