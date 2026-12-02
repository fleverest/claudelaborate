/**
 * Messages (SPEC.md §4): the plaintext payload, the signed envelope, and the
 * receive-side checks of §4.4.
 */
import { type Bytes, concat, copy, equal, expectBytes, fromUtf8, readU32, readU64, randomBytes, u32, u64 } from "./bytes.js";
import { CryptoError } from "./errors.js";
import { type Identity, TYPE_ENVELOPE, VERSION } from "./identity.js";
import { ROOM_ID_BYTES, type RoomKey, deriveMessageKey } from "./roomkey.js";
import { SIGNATURE_BYTES, sign, verify } from "./sig.js";

export const HEADER_BYTES = 106;
const LOG_HEAD_OFFSET = 62;
const NONCE_OFFSET = 94;
export const MSG_ID_BYTES = 16;
export const MAX_ENVELOPE_BYTES = 65_536;
export const MAX_BODY_BYTES = 60_000;
const PAYLOAD_HEADER_BYTES = 21;
const PAD_BLOCK = 64;
const TAG_BYTES = 16;
/** Header, the smallest payload (64) with its tag, and the signature: 250. */
export const MIN_ENVELOPE_BYTES = HEADER_BYTES + PAD_BLOCK + TAG_BYTES + SIGNATURE_BYTES;

export const Kind = { TEXT: 0x01, JSON: 0x02 } as const;

// ------------------------------------------------------------------- payload

export interface Payload {
  /** Any u8. Kinds other than 0x01 and 0x02 must be shown as unsupported, not dropped (§4.2). */
  kind: number;
  /** `msg_id` of the newest message the sender had seen, or 16 zero bytes. */
  parent: Bytes;
  body: Bytes;
}

/** Encodes a payload with minimal zero padding to a multiple of 64 bytes (§4.2). */
export function encodePayload(payload: { kind: number; parent: Uint8Array; body: Uint8Array }): Bytes {
  const { kind, parent, body } = payload;
  if (!Number.isInteger(kind) || kind < 0 || kind > 0xff) throw new RangeError("kind must be a u8");
  expectBytes(parent, MSG_ID_BYTES, "parent");
  if (!(body instanceof Uint8Array)) throw new TypeError("body must be a Uint8Array");
  if (body.length > MAX_BODY_BYTES) throw new CryptoError("too_large", `body exceeds ${MAX_BODY_BYTES} bytes`);
  const unpadded = PAYLOAD_HEADER_BYTES + body.length;
  const out = new Uint8Array(Math.ceil(unpadded / PAD_BLOCK) * PAD_BLOCK);
  out[0] = kind;
  out.set(parent, 1);
  out.set(u32(body.length), 17);
  out.set(body, PAYLOAD_HEADER_BYTES);
  return out;
}

/**
 * Parses a payload strictly: length a non-zero multiple of 64, `body_len` at
 * most 60,000 and within the payload, padding all zero and shorter than 64
 * bytes (the minimal padding §4.2 and §11 describe). For kinds 0x01 and 0x02
 * the body must be valid UTF-8. Throws `bad_payload` or `bad_padding`.
 */
export function decodePayload(bytes: Uint8Array): Payload {
  if (bytes.length < PAD_BLOCK || bytes.length % PAD_BLOCK !== 0) {
    throw new CryptoError("bad_payload", "payload length is not a non-zero multiple of 64");
  }
  const bodyLen = readU32(bytes, 17);
  if (bodyLen > MAX_BODY_BYTES) throw new CryptoError("bad_payload", "body_len exceeds 60,000");
  const end = PAYLOAD_HEADER_BYTES + bodyLen;
  if (end > bytes.length) throw new CryptoError("bad_payload", "body_len runs past the payload");
  if (bytes.length - end >= PAD_BLOCK) throw new CryptoError("bad_padding", "padding is longer than needed");
  for (let i = end; i < bytes.length; i++) {
    if (bytes[i] !== 0) throw new CryptoError("bad_padding", "padding is not all zero");
  }
  const kind = bytes[0];
  const body = bytes.slice(PAYLOAD_HEADER_BYTES, end);
  if (kind === Kind.TEXT || kind === Kind.JSON) fromUtf8(body, "bad_payload");
  return { kind, parent: bytes.slice(1, 17), body };
}

// ------------------------------------------------------------------ envelope

/** The cleartext fields of an envelope. Nothing here is authenticated until `openMessage` succeeds. */
export interface EnvelopeHeader {
  roomId: Bytes;
  epoch: number;
  sender: Bytes;
  sentAt: number;
  /** Hash of the newest log entry the sender had verified when it sent this (§4.1). */
  logHead: Bytes;
  nonce: Bytes;
}

/**
 * Reads the cleartext header of an envelope without verifying anything, so a
 * caller can pick which room key to try. Never trust these fields: pass the
 * values you expect to `openMessage`, which checks them.
 */
export function peekEnvelope(bytes: Uint8Array): EnvelopeHeader {
  if (!(bytes instanceof Uint8Array) || bytes.length < MIN_ENVELOPE_BYTES || bytes.length > MAX_ENVELOPE_BYTES) {
    throw new CryptoError("malformed", "envelope length out of range");
  }
  if (bytes[0] !== VERSION || bytes[1] !== TYPE_ENVELOPE) throw new CryptoError("malformed", "not a v1 envelope");
  return {
    roomId: bytes.slice(2, 18),
    epoch: readU32(bytes, 18),
    sender: bytes.slice(22, 54),
    sentAt: readU64(bytes, 54),
    logHead: bytes.slice(LOG_HEAD_OFFSET, NONCE_OFFSET),
    nonce: bytes.slice(NONCE_OFFSET, HEADER_BYTES),
  };
}

/** `msg_id = H(envelope without its signature)[0..16]` (§4.1). */
export async function messageId(envelope: Uint8Array): Promise<Bytes> {
  if (envelope.length < HEADER_BYTES + SIGNATURE_BYTES) throw new CryptoError("malformed", "envelope too short");
  const signed = envelope.subarray(0, envelope.length - SIGNATURE_BYTES);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", copy(signed))).slice(0, MSG_ID_BYTES);
}

export interface SealedMessage {
  envelope: Bytes;
  msgId: Bytes;
}

/**
 * Builds, encrypts and signs a message (§4.1–4.3) from `identity` under
 * `roomKey`, whose room and epoch become the header's. Choosing the right
 * epoch (the newest, and not rekey-pending) is the caller's job (§4.3).
 */
export async function sealMessage(options: {
  identity: Identity;
  roomKey: RoomKey;
  kind: number;
  body: Uint8Array;
  /** `msg_id` of the newest message received in this room; zeros for none. */
  parent: Uint8Array;
  /** Hash of the newest entry of the sender's verified log. Tells receivers which log the sender was on. */
  logHead: Uint8Array;
  sentAt?: number;
}): Promise<SealedMessage> {
  const { identity, roomKey } = options;
  expectBytes(options.logHead, 32, "logHead");
  const payload = encodePayload({ kind: options.kind, parent: options.parent, body: options.body });
  const header = concat(
    Uint8Array.of(VERSION, TYPE_ENVELOPE),
    roomKey.roomId,
    u32(roomKey.epoch),
    identity.ed25519Pub,
    u64(options.sentAt ?? Date.now()),
    options.logHead,
    randomBytes(12),
  );
  const key = await deriveMessageKey(roomKey, identity.ed25519Pub);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: header.slice(NONCE_OFFSET, HEADER_BYTES), additionalData: header }, key, payload),
  );
  const signed = concat(header, ciphertext);
  if (signed.length + SIGNATURE_BYTES > MAX_ENVELOPE_BYTES) throw new CryptoError("too_large", "envelope too large");
  const envelope = concat(signed, await sign(identity, signed));
  return { envelope, msgId: await messageId(envelope) };
}

/** What the caller expects of a received envelope. Every field is required. */
export interface OpenExpectations {
  /** The room this envelope was received in. */
  roomId: Uint8Array;
  /** The epoch the caller believes the envelope is in; must equal the header and `roomKey.epoch`. */
  epoch: number;
  /** The room key for (`roomId`, `epoch`), from the caller's verified log. */
  roomKey: RoomKey;
  /**
   * The keys allowed to send in `epoch`: the members when the epoch began,
   * according to the caller's verified log (§4.4 step 3). Use
   * `membersAtEpochStart(log, epoch)`.
   */
  allowedSenders: Iterable<Uint8Array>;
  /**
   * Decides whether the log head the sender named is acceptable: an entry of
   * the caller's verified log that lies in `epoch`, and for a message pushed
   * live, one no older than the caller's head when it arrived (§4.4 step 3).
   * Must return exactly `true` to pass.
   */
  isLogHeadAcceptable: (logHead: Bytes) => boolean | Promise<boolean>;
  /** Returns true if `msgId` was already accepted in this room (§4.4 step 5). */
  isSeen: (msgId: Bytes) => boolean | Promise<boolean>;
}

export interface OpenedMessage extends Payload {
  msgId: Bytes;
  roomId: Bytes;
  epoch: number;
  sender: Bytes;
  /** The log head the sender named; already checked by `isLogHeadAcceptable`. */
  logHead: Bytes;
  /** The sender's claimed clock. Not authenticated to anyone but the sender's own say-so. */
  sentAt: number;
}

/**
 * Verifies and decrypts a received envelope, performing the checks of §4.4 in
 * order, and fails closed: anything unexpected throws a `CryptoError`.
 *
 * 1. Length, version and type; `room_id` equals `expected.roomId`; `epoch`
 *    equals `expected.epoch` (and the room key is for that room and epoch).
 * 2. `sig` verifies under `sender` with the §2 context prefix.
 * 3. `sender` is in `expected.allowedSenders`, and `expected.isLogHeadAcceptable`
 *    accepts the log head the sender named.
 * 4. AES-GCM decryption under the sender's message key, header as AAD.
 * 5. `expected.isSeen(msgId)` is false. The caller records the ID after success.
 * 6. The payload parses and its padding is zero and minimal.
 */
export async function openMessage(envelope: Uint8Array, expected: OpenExpectations): Promise<OpenedMessage> {
  if (
    !expected ||
    typeof expected.isSeen !== "function" ||
    typeof expected.isLogHeadAcceptable !== "function" ||
    expected.allowedSenders == null ||
    !expected.roomKey
  ) {
    throw new TypeError("openMessage needs roomId, epoch, roomKey, allowedSenders, isLogHeadAcceptable and isSeen");
  }
  expectBytes(expected.roomId, ROOM_ID_BYTES, "expected.roomId");
  if (!Number.isInteger(expected.epoch) || expected.epoch < 1) throw new TypeError("expected.epoch must be a positive integer");
  const { roomKey } = expected;
  if (!equal(roomKey.roomId, expected.roomId)) throw new CryptoError("wrong_room", "room key is for another room");
  if (roomKey.epoch !== expected.epoch) throw new CryptoError("wrong_epoch", "room key is for another epoch");

  // 1. Structure, room and epoch.
  const header = peekEnvelope(envelope);
  if (!equal(header.roomId, expected.roomId)) throw new CryptoError("wrong_room", "envelope is for another room");
  if (header.epoch !== expected.epoch) throw new CryptoError("wrong_epoch", `envelope is for epoch ${header.epoch}`);

  // 2. Signature under the named sender.
  const signed = envelope.slice(0, envelope.length - SIGNATURE_BYTES);
  const sig = envelope.slice(envelope.length - SIGNATURE_BYTES);
  if (!(await verify(header.sender, sig, signed))) throw new CryptoError("bad_signature", "envelope signature");

  // 3. The sender was a member when the epoch began.
  let allowed = false;
  for (const pub of expected.allowedSenders) if (equal(pub, header.sender)) allowed = true;
  if (!allowed) throw new CryptoError("sender_not_allowed", "sender was not a member when the epoch began");
  if ((await expected.isLogHeadAcceptable(copy(header.logHead))) !== true) {
    throw new CryptoError("wrong_log_head", "the sender was on a log this client does not accept for this message");
  }

  // 4. Decrypt with the header as associated data.
  const key = await deriveMessageKey(roomKey, header.sender);
  let payload: Bytes;
  try {
    payload = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: header.nonce, additionalData: signed.subarray(0, HEADER_BYTES) },
        key,
        signed.subarray(HEADER_BYTES),
      ),
    );
  } catch {
    throw new CryptoError("decrypt_failed", "envelope ciphertext");
  }

  // 5. Replay.
  const msgId = (await crypto.subtle.digest("SHA-256", signed)).slice(0, MSG_ID_BYTES);
  const id = new Uint8Array(msgId);
  if ((await expected.isSeen(copy(id))) !== false) throw new CryptoError("replay", "msg_id already seen");

  // 6. Payload and padding.
  const parsed = decodePayload(payload);
  return {
    ...parsed,
    msgId: id,
    roomId: header.roomId,
    epoch: header.epoch,
    sender: header.sender,
    logHead: header.logHead,
    sentAt: header.sentAt,
  };
}
