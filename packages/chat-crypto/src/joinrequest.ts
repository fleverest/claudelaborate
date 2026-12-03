/**
 * Join requests (SPEC.md §6.5): a key asking the admins of a room to add it.
 *
 *   0    1    version = 0x01
 *   1    1    type    = 0x05
 *   2    16   room_id
 *   18   138  the requester's key bundle (§3)
 *   156  8    created_at
 *   164  64   sig by the bundle's ed25519_pub over bytes 0..163
 *
 * The request is signed by the key it asks to add, and names the room, so a
 * server cannot make one up or move one to another room. It says nothing
 * about who holds the key: an admin approves a request only for a fingerprint
 * someone gave them directly.
 */
import { type Bytes, concat, copy, equal, expectBytes, readU64, u64 } from "./bytes.js";
import { CryptoError } from "./errors.js";
import { type Identity, KEY_BUNDLE_BYTES, VERSION, type VerifiedKeyBundle, verifyKeyBundle, parseKeyBundle } from "./identity.js";
import { ROOM_ID_BYTES } from "./roomkey.js";
import { SIGNATURE_BYTES, sign, verify } from "./sig.js";

export const TYPE_JOIN_REQUEST = 0x05;
export const JOIN_REQUEST_BYTES = 2 + ROOM_ID_BYTES + KEY_BUNDLE_BYTES + 8 + SIGNATURE_BYTES; // 228
const SIGNED_BYTES = JOIN_REQUEST_BYTES - SIGNATURE_BYTES;

export interface JoinRequest {
  roomId: Bytes;
  /** The requester's key bundle, verified, and checked to be for the key that signed the request. */
  bundle: VerifiedKeyBundle;
  /** The requester's Ed25519 key, i.e. `bundle.ed25519Pub`. */
  pub: Bytes;
  createdAt: number;
  /** All 228 bytes. */
  bytes: Bytes;
}

/** Builds and signs a request by `identity` to join `roomId`, carrying its key bundle. */
export async function buildJoinRequest(identity: Identity, roomId: Uint8Array, bundle: Uint8Array, createdAt: number = Date.now()): Promise<Bytes> {
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  const parsed = parseKeyBundle(bundle);
  if (!equal(parsed.ed25519Pub, identity.ed25519Pub)) throw new TypeError("the bundle is not this identity's");
  const body = concat(Uint8Array.of(VERSION, TYPE_JOIN_REQUEST), roomId, bundle, u64(createdAt));
  return concat(body, await sign(identity, body));
}

/**
 * Verifies a join request for `roomId`: structure, the bundle's own
 * signature, and the request's signature by the bundle's key. Throws
 * `malformed`, `wrong_room` or `bad_signature`.
 */
export async function verifyJoinRequest(bytes: Uint8Array, roomId: Uint8Array): Promise<JoinRequest> {
  if (!(bytes instanceof Uint8Array) || bytes.length !== JOIN_REQUEST_BYTES) {
    throw new CryptoError("malformed", `a join request is ${JOIN_REQUEST_BYTES} bytes`);
  }
  if (bytes[0] !== VERSION || bytes[1] !== TYPE_JOIN_REQUEST) throw new CryptoError("malformed", "not a v1 join request");
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  if (!equal(bytes.subarray(2, 18), roomId)) throw new CryptoError("wrong_room", "the request is for another room");
  const bundleBytes = bytes.slice(18, 18 + KEY_BUNDLE_BYTES);
  const pub = bundleBytes.slice(2, 34);
  const bundle = await verifyKeyBundle(bundleBytes, { expected: pub });
  if (!(await verify(pub, bytes.subarray(SIGNED_BYTES), bytes.subarray(0, SIGNED_BYTES)))) {
    throw new CryptoError("bad_signature", "join request signature");
  }
  return { roomId: copy(roomId), bundle, pub, createdAt: readU64(bytes, 156), bytes: copy(bytes) };
}
