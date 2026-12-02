import { beforeAll, describe, expect, it } from "vitest";
import {
  type Bytes,
  type EntryFields,
  type LogState,
  Op,
  Role,
  SIG_CONTEXT,
  applyEntry,
  buildEntry,
  concat,
  emptyLog,
  epochInfo,
  extendLog,
  membersAtEpochStart,
  parseEntry,
  randomBytes,
  roleOf,
  rotates,
  verifyLog,
  wasMemberAtEpochStart,
  verifyKeyBundle,
} from "../src/index.js";
import { type Person, TestRoom, newPerson, rejectsWith } from "./util.ts";

let alice: Person, bob: Person, carol: Person, mallory: Person;
beforeAll(async () => {
  [alice, bob, carol, mallory] = await Promise.all([newPerson(), newPerson(), newPerson(), newPerson()]);
});

/** The entry a valid next step would be, with any field overridden, signed by `signer`. */
function next(state: LogState, signer: Person, op: number, fields: Partial<EntryFields> = {}): Promise<Bytes> {
  const rot = rotates(op);
  return buildEntry(signer.identity, {
    roomId: state.roomId,
    seq: state.seq + 1,
    prevHash: state.headHash,
    op,
    epoch: rot ? state.epoch + 1 : state.epoch,
    keyCommit: rot ? randomBytes(32) : state.keyCommit,
    subject: op === Op.GENESIS || op === Op.LEAVE ? signer.identity.ed25519Pub : undefined,
    role: op === Op.GENESIS ? Role.ADMIN : 0,
    // GENESIS and ADD commit to the subject's bundle; any non-zero value satisfies the verifier.
    bundleHash: op === Op.GENESIS || op === Op.ADD ? randomBytes(32) : undefined,
    ...fields,
  });
}

const invalid = (state: LogState, entry: Promise<Bytes> | Bytes) =>
  rejectsWith(Promise.resolve(entry).then((bytes) => applyEntry(state, bytes)), "invalid_entry");

describe("membership log state machine (§6)", () => {
  it("tracks members, roles, epochs, rekey-pending, and members at each epoch's start", async () => {
    const room = await TestRoom.with(alice, bob);
    expect(room.state.epoch).toBe(2);
    expect(roleOf(room.state, alice.identity.ed25519Pub)).toBe(Role.ADMIN);
    expect(roleOf(room.state, bob.identity.ed25519Pub)).toBe(Role.MEMBER);

    await room.append(alice, Op.ADD, { subject: carol, role: Role.ADMIN }); // epoch 3
    await room.append(alice, Op.SET_ROLE, { subject: bob, role: Role.ADMIN }); // still 3
    expect(room.state.epoch).toBe(3);
    await room.append(carol, Op.LEAVE); // still 3, pending
    expect(room.state.rekeyPending).toBe(true);
    expect(wasMemberAtEpochStart(room.state, carol.identity.ed25519Pub, 3)).toBe(true);
    await room.append(bob, Op.REKEY); // epoch 4
    expect(room.state.rekeyPending).toBe(false);
    await room.append(bob, Op.REMOVE, { subject: alice }); // epoch 5

    const s = room.state;
    expect(s.epoch).toBe(5);
    expect(wasMemberAtEpochStart(s, carol.identity.ed25519Pub, 3)).toBe(true);
    expect(wasMemberAtEpochStart(s, carol.identity.ed25519Pub, 4)).toBe(false);
    expect(wasMemberAtEpochStart(s, alice.identity.ed25519Pub, 4)).toBe(true);
    expect(wasMemberAtEpochStart(s, alice.identity.ed25519Pub, 5)).toBe(false);
    expect(wasMemberAtEpochStart(s, bob.identity.ed25519Pub, 1)).toBe(false);
    expect(wasMemberAtEpochStart(s, bob.identity.ed25519Pub, 6)).toBe(false);
    expect(membersAtEpochStart(s, 5)).toEqual([bob.identity.ed25519Pub]);
    expect(epochInfo(s, 3)?.startSeq).toBe(2);

    // Replaying the whole log from seq 0 gives the same state.
    const replayed = await verifyLog(room.roomId, room.entries);
    expect(replayed.headHash).toEqual(s.headHash);
    expect([...replayed.members]).toEqual([...s.members]);
  });

  it("prepareEntry returns the subject's bundle for GENESIS and ADD only (§8.4)", async () => {
    const room = new TestRoom();
    const genesis = await room.append(alice, Op.GENESIS);
    expect(genesis.bundle).toEqual(alice.bundle.bytes);
    const add = await room.append(alice, Op.ADD, { subject: bob, role: 1 });
    expect(add.bundle).toEqual(bob.bundle.bytes);
    const verified = await verifyKeyBundle(add.bundle!, { expected: parseEntry(add.entry).subject });
    expect(verified.x25519Pub).toEqual(bob.identity.x25519.pub);
    expect((await room.append(bob, Op.REKEY)).bundle).toBeNull();
    expect((await room.append(alice, Op.SET_ROLE, { subject: bob, role: 2 })).bundle).toBeNull();
  });

  it("lets the last member leave, after which nothing more can be appended", async () => {
    const room = await TestRoom.with(alice);
    await room.append(alice, Op.LEAVE);
    expect(room.state.members.size).toBe(0);
    await invalid(room.state, next(room.state, alice, Op.REKEY));
    await invalid(room.state, next(room.state, alice, Op.ADD, { subject: bob.identity.ed25519Pub, role: 1 }));
  });

  it("allows a no-op SET_ROLE and an admin demoting themselves when another admin remains", async () => {
    const room = await TestRoom.with(alice, bob);
    await room.append(alice, Op.SET_ROLE, { subject: bob, role: Role.MEMBER });
    await room.append(alice, Op.SET_ROLE, { subject: bob, role: Role.ADMIN });
    await room.append(alice, Op.SET_ROLE, { subject: alice, role: Role.MEMBER });
    expect(roleOf(room.state, alice.identity.ed25519Pub)).toBe(Role.MEMBER);
  });

  describe("rejects", () => {
    let room: TestRoom; // alice admin, bob member, epoch 2
    let s: LogState;
    beforeAll(async () => {
      room = await TestRoom.with(alice, bob);
      s = room.state;
    });

    it("structure: wrong length, version, type", async () => {
      const good = await next(s, alice, Op.REKEY);
      await rejectsWith(applyEntry(s, good.subarray(0, 227)), "malformed");
      await rejectsWith(applyEntry(s, concat(good, new Uint8Array(1))), "malformed");
      for (const [i, v] of [[0, 2], [1, 1]]) {
        const bad = new Uint8Array(good);
        bad[i] = v;
        await rejectsWith(applyEntry(s, bad), "malformed");
      }
    });

    it("§6.3.1: wrong room, seq gap, seq repeat, wrong prev_hash", async () => {
      await invalid(s, next(s, alice, Op.REKEY, { roomId: randomBytes(16) }));
      await invalid(s, next(s, alice, Op.REKEY, { seq: s.seq + 2 }));
      await invalid(s, next(s, alice, Op.REKEY, { seq: s.seq }));
      await invalid(s, next(s, alice, Op.REKEY, { prevHash: randomBytes(32) }));
      await invalid(emptyLog(s.roomId), next(emptyLog(s.roomId), alice, Op.GENESIS, { prevHash: randomBytes(32) }));
    });

    it("§6.3.2: tampered entry, signature by someone other than signer, no context prefix", async () => {
      const good = await next(s, alice, Op.REKEY);
      const tampered = new Uint8Array(good);
      tampered[100] ^= 1;
      await rejectsWith(applyEntry(s, tampered), "bad_signature");
      const sigFlip = new Uint8Array(good);
      sigFlip[227] ^= 1;
      await rejectsWith(applyEntry(s, sigFlip), "bad_signature");
      // signer field names alice, signature by bob
      const forged = concat(good.subarray(0, 196), new Uint8Array(await crypto.subtle.sign("Ed25519", bob.identity.signingKey, concat(SIG_CONTEXT, good.subarray(0, 196)))));
      await rejectsWith(applyEntry(s, forged), "bad_signature");
      // alice's own key, but no context prefix
      const plain = concat(good.subarray(0, 196), new Uint8Array(await crypto.subtle.sign("Ed25519", alice.identity.signingKey, good.subarray(0, 196))));
      await rejectsWith(applyEntry(s, plain), "bad_signature");
    });

    it("unknown ops", async () => {
      for (const op of [0x00, 0x07, 0xff]) await invalid(s, next(s, alice, op, { epoch: s.epoch, keyCommit: s.keyCommit }));
    });

    it("GENESIS: not first, subject not signer, role not admin, epoch not 1, zero commit; first entry not GENESIS", async () => {
      const e = emptyLog(s.roomId);
      await invalid(s, next(s, alice, Op.GENESIS, { epoch: s.epoch + 1 }));
      await invalid(e, next(e, alice, Op.GENESIS, { subject: bob.identity.ed25519Pub }));
      await invalid(e, next(e, alice, Op.GENESIS, { role: Role.MEMBER }));
      await invalid(e, next(e, alice, Op.GENESIS, { epoch: 2 }));
      await invalid(e, next(e, alice, Op.GENESIS, { epoch: 0 }));
      await invalid(e, next(e, alice, Op.GENESIS, { keyCommit: new Uint8Array(32) }));
      await invalid(e, next(e, alice, Op.REKEY, { epoch: 1 }));
      await invalid(e, next(e, alice, Op.ADD, { epoch: 1, subject: alice.identity.ed25519Pub, role: 2 }));
    });

    it("ADD: by a plain member, by a non-member, of a member, of zero, with role 0 or 3", async () => {
      const carolPub = carol.identity.ed25519Pub;
      await invalid(s, next(s, bob, Op.ADD, { subject: carolPub, role: 1 }));
      await invalid(s, next(s, mallory, Op.ADD, { subject: carolPub, role: 1 }));
      await invalid(s, next(s, alice, Op.ADD, { subject: bob.identity.ed25519Pub, role: 1 }));
      await invalid(s, next(s, alice, Op.ADD, { subject: alice.identity.ed25519Pub, role: 2 }));
      await invalid(s, next(s, alice, Op.ADD, { subject: new Uint8Array(32), role: 1 }));
      await invalid(s, next(s, alice, Op.ADD, { subject: carolPub, role: 0 }));
      await invalid(s, next(s, alice, Op.ADD, { subject: carolPub, role: 3 }));
    });

    it("REMOVE: by a plain member, of a non-member, of the signer, with a role", async () => {
      await invalid(s, next(s, bob, Op.REMOVE, { subject: alice.identity.ed25519Pub }));
      await invalid(s, next(s, alice, Op.REMOVE, { subject: carol.identity.ed25519Pub }));
      await invalid(s, next(s, alice, Op.REMOVE, { subject: alice.identity.ed25519Pub }));
      await invalid(s, next(s, alice, Op.REMOVE, { subject: bob.identity.ed25519Pub, role: 1 }));
    });

    it("LEAVE: by a non-member, for someone else, with a role, by the last admin", async () => {
      await invalid(s, next(s, mallory, Op.LEAVE));
      await invalid(s, next(s, bob, Op.LEAVE, { subject: alice.identity.ed25519Pub }));
      await invalid(s, next(s, bob, Op.LEAVE, { role: 1 }));
      await invalid(s, next(s, alice, Op.LEAVE)); // bob would be left with no admin
    });

    it("REKEY: by a non-member, with a subject, with a role", async () => {
      await invalid(s, next(s, mallory, Op.REKEY));
      await invalid(s, next(s, bob, Op.REKEY, { subject: bob.identity.ed25519Pub }));
      await invalid(s, next(s, bob, Op.REKEY, { role: 1 }));
    });

    it("SET_ROLE: by a plain member, of a non-member, to role 0 or 3, demoting the last admin", async () => {
      await invalid(s, next(s, bob, Op.SET_ROLE, { subject: bob.identity.ed25519Pub, role: 2 }));
      await invalid(s, next(s, alice, Op.SET_ROLE, { subject: carol.identity.ed25519Pub, role: 1 }));
      await invalid(s, next(s, alice, Op.SET_ROLE, { subject: bob.identity.ed25519Pub, role: 0 }));
      await invalid(s, next(s, alice, Op.SET_ROLE, { subject: bob.identity.ed25519Pub, role: 3 }));
      await invalid(s, next(s, alice, Op.SET_ROLE, { subject: alice.identity.ed25519Pub, role: 1 }));
    });

    it("rotation rules: epoch not +1, reused or zero key_commit", async () => {
      for (const op of [Op.ADD, Op.REMOVE, Op.REKEY]) {
        const extra = op === Op.ADD ? { subject: carol.identity.ed25519Pub, role: 1 } : op === Op.REMOVE ? { subject: bob.identity.ed25519Pub } : {};
        await invalid(s, next(s, alice, op, { ...extra, epoch: s.epoch }));
        await invalid(s, next(s, alice, op, { ...extra, epoch: s.epoch + 2 }));
        await invalid(s, next(s, alice, op, { ...extra, keyCommit: s.keyCommit }));
        await invalid(s, next(s, alice, op, { ...extra, keyCommit: epochInfo(s, 1)!.keyCommit }));
        await invalid(s, next(s, alice, op, { ...extra, keyCommit: new Uint8Array(32) }));
      }
    });

    it("non-rotation rules: LEAVE and SET_ROLE must repeat epoch and key_commit", async () => {
      await invalid(s, next(s, bob, Op.LEAVE, { epoch: s.epoch + 1 }));
      await invalid(s, next(s, bob, Op.LEAVE, { keyCommit: randomBytes(32) }));
      await invalid(s, next(s, alice, Op.SET_ROLE, { subject: bob.identity.ed25519Pub, role: 2, epoch: s.epoch + 1, keyCommit: randomBytes(32) }));
      await invalid(s, next(s, alice, Op.SET_ROLE, { subject: bob.identity.ed25519Pub, role: 2, keyCommit: randomBytes(32) }));
    });

    it("REMOVE of the signer even when another admin would remain", async () => {
      const r = await TestRoom.with(alice, bob);
      await r.append(alice, Op.SET_ROLE, { subject: bob, role: Role.ADMIN });
      await invalid(r.state, next(r.state, alice, Op.REMOVE, { subject: alice.identity.ed25519Pub }));
    });

    it("a removed member can no longer sign entries", async () => {
      const r = await TestRoom.with(alice, bob);
      await r.append(alice, Op.REMOVE, { subject: bob });
      await invalid(r.state, next(r.state, bob, Op.REKEY));
    });
  });

  describe("fork detection (§6.3)", () => {
    it("accepts a log that extends the pinned head, refuses one that forks or stops short", async () => {
      const room = await TestRoom.with(alice, bob, carol);
      const pinned = { seq: room.state.seq, hash: room.state.headHash };
      await room.append(alice, Op.REKEY);
      await expect(verifyLog(room.roomId, room.entries, pinned)).resolves.toBeDefined();
      await rejectsWith(verifyLog(room.roomId, room.entries.slice(0, 2), pinned), "log_fork");

      // A different history of the same length: alice re-signs entry 2 differently.
      const base = await verifyLog(room.roomId, room.entries.slice(0, 2));
      const fork = await next(base, alice, Op.ADD, { subject: mallory.identity.ed25519Pub, role: 1 });
      await rejectsWith(verifyLog(room.roomId, [...room.entries.slice(0, 2), fork], pinned), "log_fork");

      // Incremental: extending a verified state checks prev_hash.
      await rejectsWith(extendLog(room.state, [fork]), "invalid_entry");
    });
  });

  it("parseEntry exposes every field", async () => {
    const room = await TestRoom.with(alice);
    const e = parseEntry(room.entries[0]);
    expect(e).toMatchObject({ seq: 0, op: Op.GENESIS, epoch: 1, role: 2 });
    expect(e.signer).toEqual(alice.identity.ed25519Pub);
    expect(e.subject).toEqual(alice.identity.ed25519Pub);
  });
});
