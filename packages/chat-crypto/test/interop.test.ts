/**
 * Structures built by this package are accepted by the server's parsers in
 * ../../src/wire.ts (pure functions, imported directly).
 */
import { describe, expect, it } from "vitest";
import { authResponse as serverAuthResponse, parseEntry as serverParseEntry, parseEnvelope, parseWrap, sha256, verifySigned } from "../../../src/wire.ts";
import { Op, authResponse, entryHash, parseWrapRecord, sealMessage, signAuthResponse } from "../src/index.js";
import { TestRoom, newPerson } from "./util.ts";

describe("interop with src/wire.ts", () => {
  it("log entries: parseEntry reads the same fields and verifySigned accepts the signature", async () => {
    const [alice, bob, carol] = await Promise.all([newPerson(), newPerson(), newPerson()]);
    const room = await TestRoom.with(alice, bob, carol);
    await room.append(alice, Op.SET_ROLE, { subject: bob, role: 2 });
    await room.append(carol, Op.LEAVE);
    await room.append(bob, Op.REKEY);
    await room.append(bob, Op.REMOVE, { subject: alice });
    let prev = new Uint8Array(32);
    for (const [seq, bytes] of room.entries.entries()) {
      const parsed = serverParseEntry(bytes);
      expect(parsed).not.toBeNull();
      expect(parsed!.seq).toBe(seq);
      expect(parsed!.roomId).toEqual(room.roomId);
      expect(parsed!.prevHash).toEqual(prev);
      expect(await verifySigned(parsed!.signer, parsed!.sig, parsed!.signed)).toBe(true);
      prev = await sha256(bytes);
      expect(await entryHash(bytes)).toEqual(prev);
    }
  });

  it("wrap records: parseWrap reads recipient and key_epoch", async () => {
    const [alice, bob] = await Promise.all([newPerson(), newPerson()]);
    const room = await TestRoom.with(alice);
    const prepared = await room.append(alice, Op.ADD, { subject: bob, role: 1, history: [room.keys.get(1)!] });
    expect(prepared.wraps).toHaveLength(3);
    for (const w of prepared.wraps) {
      const parsed = parseWrap(w);
      expect(parsed).not.toBeNull();
      expect(parsed!.recipient).toEqual(parseWrapRecord(w).recipient);
      expect(parsed!.keyEpoch).toBe(parseWrapRecord(w).keyEpoch);
    }
  });

  it("envelopes: parseEnvelope accepts them and verifySigned accepts the signature, smallest and largest", async () => {
    const [alice] = await Promise.all([newPerson()]);
    const room = await TestRoom.with(alice);
    const key = room.keys.get(1)!;
    for (const size of [0, 43, 44, 60_000]) {
      const { envelope, msgId } = await sealMessage({ identity: alice.identity, roomKey: key, kind: 2, body: new Uint8Array(size), parent: new Uint8Array(16), logHead: room.state.headHash });
      const parsed = parseEnvelope(envelope);
      expect(parsed).not.toBeNull();
      expect(parsed!.roomId).toEqual(room.roomId);
      expect(parsed!.epoch).toBe(1);
      expect(parsed!.sender).toEqual(alice.identity.ed25519Pub);
      expect(parsed!.logHead).toEqual(room.state.headHash);
      expect(await verifySigned(parsed!.sender, parsed!.sig, parsed!.signed)).toBe(true);
      expect((await sha256(parsed!.signed)).slice(0, 16)).toEqual(msgId);
    }
  });

  it("auth response: same bytes as the server builds, and the server verifies the signature", async () => {
    const alice = await newPerson();
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    for (const roomId of [crypto.getRandomValues(new Uint8Array(16)), null]) {
      const host = "example.com";
      for (const create of [false, true]) {
        const mine = authResponse({ nonce, roomId, pub: alice.identity.ed25519Pub, host, create });
        const theirs = serverAuthResponse(nonce, roomId ?? new Uint8Array(16), alice.identity.ed25519Pub, host, create)!;
        expect(mine).toEqual(theirs);
        const sig = await signAuthResponse(alice.identity, { nonce, roomId, host, create });
        expect(await verifySigned(alice.identity.ed25519Pub, sig, theirs)).toBe(true);
        // A signature for one value of the flag does not verify for the other.
        const other = serverAuthResponse(nonce, roomId ?? new Uint8Array(16), alice.identity.ed25519Pub, host, !create)!;
        expect(await verifySigned(alice.identity.ed25519Pub, sig, other)).toBe(false);
      }
    }
  });
});
