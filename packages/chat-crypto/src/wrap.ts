/**
 * Wrap records (SPEC.md §5.3): one epoch's room key encrypted to one
 * recipient's X25519 key, with an ephemeral X25519 key per log entry.
 */
import { type Bytes, concat, equal, expectBytes, isZero, randomBytes, readU32, u32, utf8 } from "./bytes.js";
import { CryptoError } from "./errors.js";
import type { Identity, VerifiedKeyBundle, X25519KeyPair } from "./identity.js";
import { ROOM_ID_BYTES, type RoomKey, roomKeyFromHkdf, importRoomKeyHkdf } from "./roomkey.js";

export const WRAP_BYTES = 128;
const WRAP_INFO = utf8("claudelaborate/v1/wrap");
const AES_GCM = "AES-GCM";

export interface WrapRecord {
  readonly recipient: Bytes;
  readonly keyEpoch: number;
  readonly ephPub: Bytes;
  readonly nonce: Bytes;
  /** 48 bytes: the encrypted 32-byte room key and the GCM tag. */
  readonly ciphertext: Bytes;
}

export function parseWrapRecord(bytes: Uint8Array): WrapRecord {
  if (!(bytes instanceof Uint8Array) || bytes.length !== WRAP_BYTES) {
    throw new CryptoError("malformed", "a wrap record is 128 bytes");
  }
  return {
    recipient: bytes.slice(0, 32),
    keyEpoch: readU32(bytes, 32),
    ephPub: bytes.slice(36, 68),
    nonce: bytes.slice(68, 80),
    ciphertext: bytes.slice(80, 128),
  };
}

/**
 * X25519 that refuses the all-zero output (§5.3). Throws `bad_key_agreement`
 * if WebCrypto rejects the key or the result is zero.
 */
async function x25519(privateKey: CryptoKey, publicKey: Uint8Array): Promise<Bytes> {
  let shared: Bytes;
  try {
    const pub = await crypto.subtle.importKey("raw", concat(publicKey), "X25519", false, []);
    // Cast: the Workers typings spell this member `$public`; every runtime reads `public`.
    const algorithm = { name: "X25519", public: pub } as unknown as Parameters<SubtleCrypto["deriveBits"]>[0];
    shared = new Uint8Array(await crypto.subtle.deriveBits(algorithm, privateKey, 256));
  } catch {
    // WebCrypto implementations that follow the Secure Curves draft already
    // throw on a zero result; treat any failure the same way.
    throw new CryptoError("bad_key_agreement", "X25519 failed");
  }
  assertNonZeroShared(shared);
  return shared;
}

/** Throws `bad_key_agreement` if `shared` is all zero. Exported for tests. */
export function assertNonZeroShared(shared: Uint8Array): void {
  if (isZero(shared)) throw new CryptoError("bad_key_agreement", "all-zero X25519 shared secret");
}

async function wrapKeyFor(shared: Bytes, ephPub: Uint8Array, recipientX25519: Uint8Array): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  shared.fill(0);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: concat(ephPub, recipientX25519), info: WRAP_INFO },
    ikm,
    { name: AES_GCM, length: 256 },
    false,
    ["encrypt", "decrypt", "unwrapKey"],
  );
}

/** `room_id || key_epoch || recipient || signer`, 84 bytes. */
const wrapAad = (roomId: Uint8Array, keyEpoch: number, recipient: Uint8Array, signer: Uint8Array): Bytes =>
  concat(roomId, u32(keyEpoch), recipient, signer);

export interface WrapItem {
  /** The key to send. Must have `raw`. */
  roomKey: RoomKey;
  /** The recipient's verified key bundle; its X25519 key is the one used. */
  recipient: VerifiedKeyBundle;
}

/**
 * Wraps room keys for the wrap records uploaded with one log entry. One
 * ephemeral X25519 key pair is generated for the call and dropped when it
 * returns (§5.3: one per log entry), so pass every record of an entry in one
 * call. `signer` is the Ed25519 key that signs that entry.
 */
export async function wrapRoomKeys(options: { roomId: Uint8Array; signer: Uint8Array; items: readonly WrapItem[] }): Promise<Bytes[]> {
  const { roomId, signer, items } = options;
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  expectBytes(signer, 32, "signer");
  const ephemeral = (await crypto.subtle.generateKey("X25519", false, ["deriveBits"])) as CryptoKeyPair;
  const ephPub = new Uint8Array((await crypto.subtle.exportKey("raw", ephemeral.publicKey)) as ArrayBuffer);
  const out: Bytes[] = [];
  for (const { roomKey, recipient } of items) {
    if (!equal(roomKey.roomId, roomId)) throw new CryptoError("wrong_room", "room key is for another room");
    if (!roomKey.raw) throw new TypeError("wrapping needs a RoomKey that kept its raw bytes");
    expectBytes(recipient.ed25519Pub, 32, "recipient.ed25519Pub");
    expectBytes(recipient.x25519Pub, 32, "recipient.x25519Pub");
    const wrapKey = await wrapKeyFor(await x25519(ephemeral.privateKey, recipient.x25519Pub), ephPub, recipient.x25519Pub);
    const nonce = randomBytes(12);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: AES_GCM, iv: nonce, additionalData: wrapAad(roomId, roomKey.epoch, recipient.ed25519Pub, signer) },
        wrapKey,
        roomKey.raw,
      ),
    );
    out.push(concat(recipient.ed25519Pub, u32(roomKey.epoch), ephPub, nonce, ciphertext));
  }
  return out;
}

/**
 * Opens a wrap record addressed to `identity` and checks the key against
 * `expectedCommit`, the `key_commit` of the log entry that introduced
 * `expectedEpoch`. `signer` is the signer of the log entry the record came
 * with. Tries the current X25519 key and then earlier ones.
 *
 * Throws `wrong_recipient`, `wrong_epoch`, `bad_key_agreement`,
 * `decrypt_failed` or `key_commit_mismatch`. On any failure the key must be
 * treated as unavailable.
 */
export async function unwrapRoomKey(
  wrap: Uint8Array,
  options: {
    identity: Identity;
    roomId: Uint8Array;
    signer: Uint8Array;
    expectedEpoch: number;
    expectedCommit: Uint8Array;
    /** Keep the raw key bytes in the result (needed to re-wrap or persist outside IndexedDB). Default false. */
    keepRaw?: boolean;
  },
): Promise<RoomKey> {
  const { identity, roomId, signer, expectedEpoch, expectedCommit } = options;
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  expectBytes(signer, 32, "signer");
  expectBytes(expectedCommit, 32, "expectedCommit");
  const record = parseWrapRecord(wrap);
  if (!equal(record.recipient, identity.ed25519Pub)) throw new CryptoError("wrong_recipient", "wrap is for someone else");
  if (record.keyEpoch !== expectedEpoch) throw new CryptoError("wrong_epoch", `wrap is for epoch ${record.keyEpoch}`);

  const aad = wrapAad(roomId, record.keyEpoch, record.recipient, signer);
  const candidates: X25519KeyPair[] = [identity.x25519, ...identity.previousX25519];
  for (const pair of candidates) {
    const wrapKey = await wrapKeyFor(await x25519(pair.privateKey, record.ephPub), record.ephPub, pair.pub);
    const params = { name: AES_GCM, iv: record.nonce, additionalData: aad };
    let key: CryptoKey;
    let raw: Bytes | null = null;
    try {
      if (options.keepRaw) {
        raw = new Uint8Array(await crypto.subtle.decrypt(params, wrapKey, record.ciphertext));
        if (raw.length !== 32) throw new Error("wrong length");
        key = await importRoomKeyHkdf(raw);
      } else {
        // The raw key never enters JavaScript memory on this path.
        key = await crypto.subtle.unwrapKey("raw", record.ciphertext, wrapKey, params, "HKDF", false, [
          "deriveKey",
          "deriveBits",
        ]);
      }
    } catch {
      continue; // not this X25519 key, or tampered
    }
    return roomKeyFromHkdf(key, raw, roomId, record.keyEpoch, expectedCommit);
  }
  throw new CryptoError("decrypt_failed", "wrap record did not decrypt");
}
