/**
 * An independent implementation of the byte formats and derivations in
 * SPEC.md, written against node:crypto (OpenSSL) rather than WebCrypto and
 * sharing no code with ../src. It generates test/vectors.json and is used by
 * the tests to cross-check what the package produces.
 *
 * Node-only; never imported by src.
 */
import * as nc from "node:crypto";

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const unhex = (text: string): Buffer => Buffer.from(text, "hex");
const cat = (...parts: Uint8Array[]): Buffer => Buffer.concat(parts);
const ascii = (text: string): Buffer => Buffer.from(text, "ascii");
const be32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const be64 = (n: number): Buffer => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
const sha256 = (bytes: Uint8Array): Buffer => nc.createHash("sha256").update(bytes).digest();
/** Deterministic test bytes: SHA-256 of a label, truncated or repeated as needed. */
const fixed = (label: string, length: number): Buffer => {
  let out: Buffer = Buffer.alloc(0);
  for (let i = 0; out.length < length; i++) out = cat(out, sha256(ascii(`${label}/${i}`)));
  return out.subarray(0, length);
};

// --------------------------------------------------------------- primitives

const SIG_CONTEXT = cat(ascii("claudelaborate/v1/sig"), Buffer.of(0));
const ED_PKCS8 = unhex("302e020100300506032b657004220420");
const X_PKCS8 = unhex("302e020100300506032b656e04220420");
const ED_SPKI = unhex("302a300506032b6570032100");
const X_SPKI = unhex("302a300506032b656e032100");

export function edPrivate(seed: Uint8Array): nc.KeyObject {
  return nc.createPrivateKey({ key: cat(ED_PKCS8, seed), format: "der", type: "pkcs8" });
}
export function edPublicRaw(seed: Uint8Array): Buffer {
  return nc.createPublicKey(edPrivate(seed)).export({ format: "der", type: "spki" }).subarray(12);
}
export function edPublic(raw: Uint8Array): nc.KeyObject {
  return nc.createPublicKey({ key: cat(ED_SPKI, raw), format: "der", type: "spki" });
}
function xPrivate(raw: Uint8Array): nc.KeyObject {
  return nc.createPrivateKey({ key: cat(X_PKCS8, raw), format: "der", type: "pkcs8" });
}
export function xPublicRaw(raw: Uint8Array): Buffer {
  return nc.createPublicKey(xPrivate(raw)).export({ format: "der", type: "spki" }).subarray(12);
}
export function x25519(priv: Uint8Array, pub: Uint8Array): Buffer {
  return nc.diffieHellman({
    privateKey: xPrivate(priv),
    publicKey: nc.createPublicKey({ key: cat(X_SPKI, pub), format: "der", type: "spki" }),
  });
}

/** Ed25519 signature with the §2 context prefix. */
export const signCtx = (seed: Uint8Array, body: Uint8Array): Buffer => nc.sign(null, cat(SIG_CONTEXT, body), edPrivate(seed));
export const verifyCtx = (pub: Uint8Array, sig: Uint8Array, body: Uint8Array): boolean =>
  nc.verify(null, cat(SIG_CONTEXT, body), edPublic(pub), sig);

export const hkdf = (ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Buffer =>
  Buffer.from(nc.hkdfSync("sha256", ikm, salt, info, 32));

export function gcmSeal(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Buffer {
  const cipher = nc.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  return cat(cipher.update(plaintext), cipher.final(), cipher.getAuthTag());
}
export function gcmOpen(key: Uint8Array, iv: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Buffer {
  const decipher = nc.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  return cat(decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final());
}

// ---------------------------------------------------------------- the spec

export const msgKey = (roomKey: Uint8Array, roomId: Uint8Array, epoch: number, sender: Uint8Array): Buffer =>
  hkdf(roomKey, cat(roomId, be32(epoch)), cat(ascii("claudelaborate/v1/msg"), sender));
export const keyCommit = (roomKey: Uint8Array, roomId: Uint8Array, epoch: number): Buffer =>
  hkdf(roomKey, cat(roomId, be32(epoch)), ascii("claudelaborate/v1/commit"));
export const wrapKey = (shared: Uint8Array, ephPub: Uint8Array, recipientX: Uint8Array): Buffer =>
  hkdf(shared, cat(ephPub, recipientX), ascii("claudelaborate/v1/wrap"));

/** Opens a wrap record with node:crypto (§5.3). */
export function openWrap(
  wrap: Uint8Array,
  recipientXPriv: Uint8Array,
  roomId: Uint8Array,
  signer: Uint8Array,
): { keyEpoch: number; roomKey: Buffer } {
  const w = Buffer.from(wrap);
  const recipient = w.subarray(0, 32);
  const keyEpoch = w.readUInt32BE(32);
  const ephPub = w.subarray(36, 68);
  const shared = x25519(recipientXPriv, ephPub);
  if (shared.every((b) => b === 0)) throw new Error("zero shared");
  const key = wrapKey(shared, ephPub, xPublicRaw(recipientXPriv));
  const aad = cat(roomId, be32(keyEpoch), recipient, signer);
  return { keyEpoch, roomKey: gcmOpen(key, w.subarray(68, 80), aad, w.subarray(80)) };
}

/** Opens an envelope with node:crypto (§4), returning the payload fields. */
export function openEnvelope(env: Uint8Array, roomKey: Uint8Array) {
  const e = Buffer.from(env);
  const signed = e.subarray(0, e.length - 64);
  const header = e.subarray(0, 106);
  const roomId = e.subarray(2, 18);
  const epoch = e.readUInt32BE(18);
  const sender = e.subarray(22, 54);
  if (!verifyCtx(sender, e.subarray(e.length - 64), signed)) throw new Error("bad sig");
  const payload = gcmOpen(msgKey(roomKey, roomId, epoch, sender), e.subarray(94, 106), header, e.subarray(106, e.length - 64));
  const bodyLen = payload.readUInt32BE(17);
  return {
    kind: payload[0],
    parent: payload.subarray(1, 17),
    body: payload.subarray(21, 21 + bodyLen),
    padding: payload.subarray(21 + bodyLen),
    logHead: e.subarray(62, 94),
    msgId: sha256(signed).subarray(0, 16),
  };
}

export function payload(kind: number, parent: Uint8Array, body: Uint8Array): Buffer {
  const unpadded = cat(Buffer.of(kind), parent, be32(body.length), body);
  return cat(unpadded, Buffer.alloc((64 - (unpadded.length % 64)) % 64));
}

const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";
export function fingerprint(pub: Uint8Array): { digest10: Buffer; text: string } {
  const digest10 = sha256(cat(ascii("claudelaborate/v1/fingerprint"), Buffer.of(0), pub)).subarray(0, 10);
  // 80 bits as a big integer, 16 base32 digits, most significant first.
  let n = BigInt(`0x${digest10.toString("hex")}`);
  const digits: string[] = [];
  for (let i = 0; i < 16; i++) {
    digits.unshift(CROCKFORD[Number(n & 31n)]);
    n >>= 5n;
  }
  const text = digits.join("");
  return { digest10, text: `${text.slice(0, 4)}-${text.slice(4, 8)}-${text.slice(8, 12)}-${text.slice(12)}` };
}

export function backup(seed: Uint8Array, xPrivs: Uint8Array[], passphrase: string, iterations: number, salt: Uint8Array, nonce: Uint8Array): Buffer {
  const header = cat(ascii("CLBK"), Buffer.of(1, 1), be32(iterations), salt, nonce);
  const key = nc.pbkdf2Sync(Buffer.from(passphrase.normalize("NFC"), "utf8"), salt, iterations, 32, "sha256");
  return cat(header, gcmSeal(key, nonce, header, cat(seed, Buffer.of(xPrivs.length), ...xPrivs)));
}

// ------------------------------------------------------------------ vectors

export function generateVectors() {
  const person = (name: string) => {
    const seed = fixed(`${name}/ed25519`, 32);
    const xPriv = fixed(`${name}/x25519`, 32);
    const pub = edPublicRaw(seed);
    return { seed, pub, xPriv, xPub: xPublicRaw(xPriv), id: b64url(pub) };
  };
  const alice = person("alice");
  const bob = person("bob");
  const roomId = fixed("room", 16);

  // Signatures.
  const sigBody = ascii("claudelaborate test body");
  const signature = {
    body: hex(sigBody),
    sig: hex(signCtx(alice.seed, sigBody)),
    sig_without_context: hex(nc.sign(null, sigBody, edPrivate(alice.seed))),
  };

  // Key bundle.
  const bundleCreatedAt = 1_760_000_000_000;
  const bundleBody = cat(Buffer.of(1, 2), alice.pub, alice.xPub, be64(bundleCreatedAt));
  const bundle = cat(bundleBody, signCtx(alice.seed, bundleBody));
  const bobBundleBody = cat(Buffer.of(1, 2), bob.pub, bob.xPub, be64(bundleCreatedAt + 500));
  const bobBundle = cat(bobBundleBody, signCtx(bob.seed, bobBundleBody));

  // Room keys and derivations.
  const roomKey1 = fixed("room-key/1", 32);
  const roomKey2 = fixed("room-key/2", 32);
  const commit1 = keyCommit(roomKey1, roomId, 1);
  const commit2 = keyCommit(roomKey2, roomId, 2);

  // Log: GENESIS by alice, then ADD bob as member.
  const entry = (seq: number, prev: Uint8Array, op: number, signer: typeof alice, createdAt: number, epoch: number, commit: Uint8Array, subject: Uint8Array, role: number, subjectBundle: Uint8Array | null) => {
    const bundleHash = subjectBundle ? sha256(subjectBundle) : Buffer.alloc(32);
    const body = cat(Buffer.of(1, 3), roomId, be32(seq), prev, Buffer.of(op), signer.pub, be64(createdAt), be32(epoch), commit, subject, Buffer.of(role), bundleHash);
    return cat(body, signCtx(signer.seed, body));
  };
  const genesis = entry(0, Buffer.alloc(32), 1, alice, 1_760_000_001_000, 1, commit1, alice.pub, 2, bundle);
  const add = entry(1, sha256(genesis), 2, alice, 1_760_000_002_000, 2, commit2, bob.pub, 1, bobBundle);

  // Wrap of epoch 2's key to bob, uploaded with the ADD signed by alice.
  const ephPriv = fixed("ephemeral", 32);
  const ephPub = xPublicRaw(ephPriv);
  const shared = x25519(ephPriv, bob.xPub);
  const wk = wrapKey(shared, ephPub, bob.xPub);
  const wrapNonce = fixed("wrap-nonce", 12);
  const wrapAad = cat(roomId, be32(2), bob.pub, alice.pub);
  const wrap = cat(bob.pub, be32(2), ephPub, wrapNonce, gcmSeal(wk, wrapNonce, wrapAad, roomKey2));

  // Envelope from bob in epoch 2.
  const parent = fixed("parent", 16);
  const body = Buffer.from("hello, room ☃", "utf8");
  const pl = payload(0x01, parent, body);
  const sentAt = 1_760_000_003_000;
  const envNonce = fixed("envelope-nonce", 12);
  const logHead = sha256(add); // bob had verified the log up to his own ADD
  const header = cat(Buffer.of(1, 1), roomId, be32(2), bob.pub, be64(sentAt), logHead, envNonce);
  const mk = msgKey(roomKey2, roomId, 2, bob.pub);
  const signedEnv = cat(header, gcmSeal(mk, envNonce, header, pl));
  const envelope = cat(signedEnv, signCtx(bob.seed, signedEnv));

  // Auth response.
  const authNonce = fixed("auth-nonce", 32);
  const host = "chat.example.com:8443";
  const authBytes = cat(Buffer.of(1, 4), authNonce, roomId, alice.pub, Buffer.of(0, host.length), ascii(host));
  const authCreateBytes = cat(Buffer.of(1, 4), authNonce, roomId, alice.pub, Buffer.of(1, host.length), ascii(host));

  // Fingerprint and backup.
  const fp = fingerprint(alice.pub);
  const passphrase = "correct horse battery staple é☃";
  const backupSalt = fixed("backup-salt", 16);
  const backupNonce = fixed("backup-nonce", 12);
  const blob = backup(alice.seed, [alice.xPriv, bob.xPriv], passphrase, 100_000, backupSalt, backupNonce);

  const personJson = (p: typeof alice) => ({
    ed25519_seed: hex(p.seed),
    ed25519_pub: hex(p.pub),
    x25519_priv: hex(p.xPriv),
    x25519_pub: hex(p.xPub),
    id: p.id,
  });
  return {
    description:
      "Generated by test/vectors-node.ts with node:crypto (OpenSSL), independently of src/. All binary values are hex. Regenerate with `npm run vectors`.",
    alice: personJson(alice),
    bob: personJson(bob),
    room_id: hex(roomId),
    signature,
    key_bundle: { created_at: bundleCreatedAt, bytes: hex(bundle) },
    key_bundle_bob: { created_at: bundleCreatedAt + 500, bytes: hex(bobBundle) },
    derivations: {
      room_key_1: hex(roomKey1),
      key_commit_1: hex(commit1),
      room_key_2: hex(roomKey2),
      key_commit_2: hex(commit2),
      msg_key_bob_epoch_2: hex(mk),
      msg_key_alice_epoch_1: hex(msgKey(roomKey1, roomId, 1, alice.pub)),
    },
    log: {
      genesis: hex(genesis),
      genesis_hash: hex(sha256(genesis)),
      add_bob: hex(add),
      add_bob_hash: hex(sha256(add)),
    },
    wrap: {
      eph_priv: hex(ephPriv),
      eph_pub: hex(ephPub),
      shared: hex(shared),
      wrap_key: hex(wk),
      nonce: hex(wrapNonce),
      aad: hex(wrapAad),
      bytes: hex(wrap),
    },
    envelope: {
      kind: 1,
      parent: hex(parent),
      body_utf8: body.toString("utf8"),
      payload: hex(pl),
      sent_at: sentAt,
      log_head: hex(logHead),
      nonce: hex(envNonce),
      header: hex(header),
      bytes: hex(envelope),
      msg_id: hex(sha256(signedEnv).subarray(0, 16)),
    },
    auth: {
      nonce: hex(authNonce),
      host,
      bytes: hex(authBytes),
      sig: hex(signCtx(alice.seed, authBytes)),
      create_bytes: hex(authCreateBytes),
      create_sig: hex(signCtx(alice.seed, authCreateBytes)),
    },
    fingerprint: { pub: hex(alice.pub), digest10: hex(fp.digest10), text: fp.text },
    backup: {
      passphrase_nfc: passphrase,
      passphrase_nfd: passphrase.normalize("NFD"),
      iterations: 100_000,
      salt: hex(backupSalt),
      nonce: hex(backupNonce),
      x25519_privs: [hex(alice.xPriv), hex(bob.xPriv)],
      blob: hex(blob),
    },
  };
}

export type Vectors = ReturnType<typeof generateVectors>;
