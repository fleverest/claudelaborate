/**
 * Room keys and the keys derived from them (SPEC.md §5.1, §5.2).
 *
 * In memory a room key is a `RoomKey`: the 32-byte secret imported as a
 * non-extractable HKDF `CryptoKey`, bound to the room and epoch it belongs to,
 * with its key commitment. The raw bytes are kept (`raw`) only when the holder
 * needs them: to wrap the key for others (the member who generated it, or an
 * admin who will share history under §6.4), or to persist it somewhere that
 * cannot store a `CryptoKey` (a Node agent). WebCrypto does not allow an
 * extractable HKDF key, so a `RoomKey` without `raw` can never yield its bytes.
 */
import { type Bytes, b64u, concat, copy, equal, expectBytes, randomBytes, u32, utf8 } from "./bytes.js";
import { CryptoError } from "./errors.js";

export const ROOM_ID_BYTES = 16;
export const ROOM_KEY_BYTES = 32;
const MAX_EPOCH = 0xffff_ffff;

const MSG_INFO = utf8("claudelaborate/v1/msg");
const COMMIT_INFO = utf8("claudelaborate/v1/commit");

export interface RoomKey {
  readonly roomId: Bytes;
  readonly epoch: number;
  /** The room key as a non-extractable HKDF key. */
  readonly key: CryptoKey;
  /** `key_commit` for this key (§5.2). */
  readonly commit: Bytes;
  /** The 32 raw bytes, or null if the holder chose not to keep them. */
  readonly raw: Bytes | null;
}

function checkRoomAndEpoch(roomId: Uint8Array, epoch: number): void {
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  if (!Number.isInteger(epoch) || epoch < 1 || epoch > MAX_EPOCH) throw new RangeError(`epoch must be a u32 >= 1: ${epoch}`);
}

/** `room_id || epoch`, the HKDF salt of §5.2. */
const saltFor = (roomId: Uint8Array, epoch: number): Bytes => concat(roomId, u32(epoch));

async function commitFor(key: CryptoKey, roomId: Uint8Array, epoch: number): Promise<Bytes> {
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: saltFor(roomId, epoch), info: COMMIT_INFO },
    key,
    256,
  );
  return new Uint8Array(bits);
}

const importHkdf = (raw: Uint8Array): Promise<CryptoKey> =>
  crypto.subtle.importKey("raw", copy(raw), "HKDF", false, ["deriveKey", "deriveBits"]);

/** Computes `key_commit` from raw room key bytes. */
export async function computeKeyCommit(raw: Uint8Array, roomId: Uint8Array, epoch: number): Promise<Bytes> {
  expectBytes(raw, ROOM_KEY_BYTES, "room key");
  checkRoomAndEpoch(roomId, epoch);
  return commitFor(await importHkdf(raw), roomId, epoch);
}

/** Generates a fresh room key for `epoch` (§5.1). The result keeps `raw`, since a new key must be wrapped. */
export async function generateRoomKey(roomId: Uint8Array, epoch: number): Promise<RoomKey> {
  checkRoomAndEpoch(roomId, epoch);
  const raw = randomBytes(ROOM_KEY_BYTES);
  const key = await importHkdf(raw);
  return { roomId: copy(roomId), epoch, key, commit: await commitFor(key, roomId, epoch), raw };
}

/**
 * Loads a room key from raw bytes, checking it against `expectedCommit` (the
 * `key_commit` of the log entry that introduced `epoch`). Throws
 * `key_commit_mismatch` if it does not match. `keepRaw` defaults to false.
 */
export async function importRoomKey(options: {
  roomId: Uint8Array;
  epoch: number;
  raw: Uint8Array;
  expectedCommit: Uint8Array;
  keepRaw?: boolean;
}): Promise<RoomKey> {
  const { roomId, epoch, raw, expectedCommit } = options;
  checkRoomAndEpoch(roomId, epoch);
  expectBytes(raw, ROOM_KEY_BYTES, "room key");
  expectBytes(expectedCommit, 32, "expectedCommit");
  const key = await importHkdf(raw);
  const commit = await commitFor(key, roomId, epoch);
  if (!equal(commit, expectedCommit)) throw new CryptoError("key_commit_mismatch", `room key for epoch ${epoch}`);
  return { roomId: copy(roomId), epoch, key, commit, raw: options.keepRaw ? copy(raw) : null };
}

/** Returns a copy of `roomKey` without its raw bytes. */
export const withoutRaw = (roomKey: RoomKey): RoomKey => ({ ...roomKey, raw: null });

/** Internal: builds a RoomKey from an HKDF key unwrapped elsewhere, after checking its commitment. */
export async function roomKeyFromHkdf(
  key: CryptoKey,
  raw: Bytes | null,
  roomId: Uint8Array,
  epoch: number,
  expectedCommit: Uint8Array,
): Promise<RoomKey> {
  const commit = await commitFor(key, roomId, epoch);
  if (!equal(commit, expectedCommit)) throw new CryptoError("key_commit_mismatch", `room key for epoch ${epoch}`);
  return { roomId: copy(roomId), epoch, key, commit, raw };
}

export const importRoomKeyHkdf = importHkdf;

const messageKeys = new WeakMap<CryptoKey, Map<string, Promise<CryptoKey>>>();

/**
 * The AES-256-GCM message key of `sender` for this room key's room and epoch
 * (§5.2): `HKDF(room_key, room_id || epoch, "claudelaborate/v1/msg" || sender, 32)`.
 * Non-extractable. Results are cached per room key and sender.
 */
export function deriveMessageKey(roomKey: RoomKey, sender: Uint8Array): Promise<CryptoKey> {
  expectBytes(sender, 32, "sender");
  let cache = messageKeys.get(roomKey.key);
  if (!cache) messageKeys.set(roomKey.key, (cache = new Map()));
  const id = `${b64u(roomKey.roomId)}.${roomKey.epoch}.${b64u(sender)}`;
  let derived = cache.get(id);
  if (!derived) {
    derived = crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: saltFor(roomKey.roomId, roomKey.epoch), info: concat(MSG_INFO, sender) },
      roomKey.key,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    derived.catch(() => cache.delete(id));
    cache.set(id, derived);
  }
  return derived;
}

/** Internal, for test vectors: the raw message-key bytes for a raw room key. */
export async function messageKeyBytes(raw: Uint8Array, roomId: Uint8Array, epoch: number, sender: Uint8Array): Promise<Bytes> {
  const key = await importHkdf(raw);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: saltFor(roomId, epoch), info: concat(MSG_INFO, sender) },
    key,
    256,
  );
  return new Uint8Array(bits);
}
