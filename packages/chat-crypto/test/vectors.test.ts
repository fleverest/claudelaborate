/**
 * Known-answer tests. test/vectors.json is produced by test/vectors-node.ts,
 * an independent node:crypto implementation; these tests check that the
 * committed file still matches that implementation, and that the package
 * (WebCrypto) reproduces or accepts every value in it.
 */
import { describe, expect, it } from "vitest";
import {
  authResponse,
  buildEntry,
  bundleHash,
  buildKeyBundle,
  computeKeyCommit,
  decodePayload,
  decryptBackup,
  emptyLog,
  encodePayload,
  encryptBackup,
  entryHash,
  fingerprint,
  fingerprintBytes,
  importRoomKey,
  messageId,
  openMessage,
  parseEntry,
  sign,
  signAuthResponse,
  unwrapRoomKey,
  verify,
  verifyKeyBundle,
  verifyLog,
  membersAtEpochStart,
  wrapContext,
  applyEntry,
} from "../src/index.js";
import { messageKeyBytes } from "../src/roomkey.js";
import { generateVectors } from "./vectors-node.ts";
import { hex, identityFromVectors, unhex, vectors as v } from "./util.ts";

const roomId = unhex(v.room_id);

describe("test vectors", () => {
  it("the committed vectors match the independent node:crypto generator", () => {
    expect(JSON.parse(JSON.stringify(generateVectors()))).toEqual(v);
  });

  it("identity import derives the same public keys as node:crypto", async () => {
    const alice = await identityFromVectors("alice");
    expect(hex(alice.ed25519Pub)).toBe(v.alice.ed25519_pub);
    expect(hex(alice.x25519.pub)).toBe(v.alice.x25519_pub);
    expect(alice.id).toBe(v.alice.id);
    expect(alice.signingKey.extractable).toBe(false);
    expect(alice.x25519.privateKey.extractable).toBe(false);
  });

  it("signatures carry the context prefix and match byte for byte", async () => {
    const alice = await identityFromVectors("alice");
    const body = unhex(v.signature.body);
    expect(hex(await sign(alice, body))).toBe(v.signature.sig);
    expect(await verify(alice.ed25519Pub, unhex(v.signature.sig), body)).toBe(true);
    expect(await verify(alice.ed25519Pub, unhex(v.signature.sig_without_context), body)).toBe(false);
  });

  it("key bundle", async () => {
    const alice = await identityFromVectors("alice");
    expect(hex(await buildKeyBundle(alice, v.key_bundle.created_at))).toBe(v.key_bundle.bytes);
    const bundle = await verifyKeyBundle(unhex(v.key_bundle.bytes), { expected: alice.ed25519Pub });
    expect(hex(bundle.x25519Pub)).toBe(v.alice.x25519_pub);
    expect(bundle.createdAt).toBe(v.key_bundle.created_at);
  });

  it("key derivations: msg_key and key_commit", async () => {
    const d = v.derivations;
    expect(hex(await computeKeyCommit(unhex(d.room_key_1), roomId, 1))).toBe(d.key_commit_1);
    expect(hex(await computeKeyCommit(unhex(d.room_key_2), roomId, 2))).toBe(d.key_commit_2);
    expect(hex(await messageKeyBytes(unhex(d.room_key_2), roomId, 2, unhex(v.bob.ed25519_pub)))).toBe(d.msg_key_bob_epoch_2);
    expect(hex(await messageKeyBytes(unhex(d.room_key_1), roomId, 1, unhex(v.alice.ed25519_pub)))).toBe(d.msg_key_alice_epoch_1);
  });

  it("log entries: built byte for byte, and verified as a log", async () => {
    const alice = await identityFromVectors("alice");
    const genesis = parseEntry(unhex(v.log.genesis));
    const rebuilt = await buildEntry(alice, {
      roomId,
      seq: 0,
      prevHash: new Uint8Array(32),
      op: genesis.op,
      createdAt: genesis.createdAt,
      epoch: 1,
      keyCommit: unhex(v.derivations.key_commit_1),
      subject: alice.ed25519Pub,
      role: 2,
      bundleHash: await bundleHash(unhex(v.key_bundle.bytes)),
    });
    expect(hex(genesis.bundleHash)).toBe(hex(await bundleHash(unhex(v.key_bundle.bytes))));
    expect(hex(parseEntry(unhex(v.log.add_bob)).bundleHash)).toBe(hex(await bundleHash(unhex(v.key_bundle_bob.bytes))));
    expect(hex(rebuilt)).toBe(v.log.genesis);
    expect(hex(await entryHash(rebuilt))).toBe(v.log.genesis_hash);

    const state = await verifyLog(roomId, [unhex(v.log.genesis), unhex(v.log.add_bob)]);
    expect(state.seq).toBe(1);
    expect(state.epoch).toBe(2);
    expect(hex(state.headHash)).toBe(v.log.add_bob_hash);
    expect(membersAtEpochStart(state, 2).map(hex).sort()).toEqual([v.alice.ed25519_pub, v.bob.ed25519_pub].sort());
    expect(membersAtEpochStart(state, 1).map(hex)).toEqual([v.alice.ed25519_pub]);
  });

  it("wrap record: bob unwraps node's record and the key matches the commitment", async () => {
    const bob = await identityFromVectors("bob");
    const state = await applyEntry(await applyEntry(emptyLog(roomId), unhex(v.log.genesis)), unhex(v.log.add_bob));
    const context = wrapContext(state, 1, 2);
    expect(hex(context.signer)).toBe(v.alice.ed25519_pub);
    const key = await unwrapRoomKey(unhex(v.wrap.bytes), { identity: bob, roomId, expectedEpoch: 2, keepRaw: true, ...context });
    expect(hex(key.raw!)).toBe(v.derivations.room_key_2);
    expect(hex(key.commit)).toBe(v.derivations.key_commit_2);
  });

  it("payload encoding and the full envelope", async () => {
    const e = v.envelope;
    const body = new TextEncoder().encode(e.body_utf8);
    expect(hex(encodePayload({ kind: e.kind, parent: unhex(e.parent), body }))).toBe(e.payload);
    expect(decodePayload(unhex(e.payload)).body).toEqual(body);
    expect(hex(await messageId(unhex(e.bytes)))).toBe(e.msg_id);

    const roomKey = await importRoomKey({ roomId, epoch: 2, raw: unhex(v.derivations.room_key_2), expectedCommit: unhex(v.derivations.key_commit_2) });
    const opened = await openMessage(unhex(e.bytes), {
      roomId,
      epoch: 2,
      roomKey,
      allowedSenders: [unhex(v.alice.ed25519_pub), unhex(v.bob.ed25519_pub)],
      isLogHeadAcceptable: (head) => hex(head) === v.log.add_bob_hash,
      isSeen: () => false,
    });
    expect(hex(opened.logHead)).toBe(e.log_head);
    expect(new TextDecoder().decode(opened.body)).toBe(e.body_utf8);
    expect(hex(opened.parent)).toBe(e.parent);
    expect(hex(opened.msgId)).toBe(e.msg_id);
    expect(opened.sentAt).toBe(e.sent_at);
    expect(hex(opened.sender)).toBe(v.bob.ed25519_pub);
  });

  it("auth response", async () => {
    const alice = await identityFromVectors("alice");
    const fields = { nonce: unhex(v.auth.nonce), roomId, host: v.auth.host };
    expect(hex(authResponse({ ...fields, pub: alice.ed25519Pub }))).toBe(v.auth.bytes);
    expect(hex(await signAuthResponse(alice, fields))).toBe(v.auth.sig);
    expect(hex(authResponse({ ...fields, pub: alice.ed25519Pub, create: true }))).toBe(v.auth.create_bytes);
    expect(hex(await signAuthResponse(alice, { ...fields, create: true }))).toBe(v.auth.create_sig);
  });

  it("fingerprint", async () => {
    const pub = unhex(v.fingerprint.pub);
    expect(hex(await fingerprintBytes(pub))).toBe(v.fingerprint.digest10);
    expect(await fingerprint(pub)).toBe(v.fingerprint.text);
    expect(v.fingerprint.text).toMatch(/^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){3}$/);
  });

  it("backup blob: same bytes from fixed salt and nonce, and decrypts with NFC or NFD passphrase", async () => {
    const b = v.backup;
    const secret = { ed25519Seed: unhex(v.alice.ed25519_seed), x25519: b.x25519_privs.map(unhex) };
    const blob = await encryptBackup(secret, b.passphrase_nfc, { iterations: b.iterations, salt: unhex(b.salt), nonce: unhex(b.nonce) });
    expect(hex(blob)).toBe(b.blob);
    for (const passphrase of [b.passphrase_nfc, b.passphrase_nfd]) {
      const out = await decryptBackup(unhex(b.blob), passphrase);
      expect(hex(out.ed25519Seed)).toBe(v.alice.ed25519_seed);
      expect(out.x25519.map(hex)).toEqual(b.x25519_privs);
    }
  });
});
