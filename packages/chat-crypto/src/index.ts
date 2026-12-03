/**
 * chat-crypto: the client-side cryptography of the claudelaborate protocol
 * (SPEC.md). WebCrypto only; no runtime dependencies and no network code.
 */
export { type CryptoErrorCode, CryptoError, isCryptoError } from "./errors.js";
export { type Bytes, b64u, fromB64u, concat, equal, randomBytes } from "./bytes.js";
export { SIG_CONTEXT, type Signer, sign, verify } from "./sig.js";
export {
  type Identity,
  type IdentitySecret,
  type X25519KeyPair,
  type KeyBundle,
  type VerifiedKeyBundle,
  KEY_BUNDLE_BYTES,
  generateIdentity,
  importIdentity,
  rotateX25519,
  wipeSecret,
  buildKeyBundle,
  parseKeyBundle,
  verifyKeyBundle,
} from "./identity.js";
export {
  type RoomKey,
  ROOM_ID_BYTES,
  generateRoomKey,
  importRoomKey,
  withoutRaw,
  computeKeyCommit,
  deriveMessageKey,
} from "./roomkey.js";
export { type JoinRequest, JOIN_REQUEST_BYTES, TYPE_JOIN_REQUEST, buildJoinRequest, verifyJoinRequest } from "./joinrequest.js";
export { type WrapRecord, type WrapItem, WRAP_BYTES, parseWrapRecord, wrapRoomKeys, unwrapRoomKey } from "./wrap.js";
export {
  type Payload,
  type EnvelopeHeader,
  type SealedMessage,
  type OpenExpectations,
  type OpenedMessage,
  Kind,
  MAX_BODY_BYTES,
  MAX_ENVELOPE_BYTES,
  MIN_ENVELOPE_BYTES,
  encodePayload,
  decodePayload,
  peekEnvelope,
  messageId,
  sealMessage,
  openMessage,
} from "./message.js";
export {
  type Entry,
  type EntryFields,
  type EpochInfo,
  type LogState,
  type Members,
  type VerifiedHead,
  type PreparedEntry,
  ENTRY_BYTES,
  Op,
  Role,
  rotates,
  parseEntry,
  buildEntry,
  verifyEntrySignature,
  entryHash,
  bundleHash,
  seqOfEntry,
  epochAtSeq,
  emptyLog,
  applyEntry,
  extendLog,
  verifyLog,
  roleOf,
  epochInfo,
  membersAtEpochStart,
  wasMemberAtEpochStart,
  prepareEntry,
  wrapContext,
} from "./log.js";
export { authHost, authResponse, signAuthResponse, verifyAuthResponse } from "./auth.js";
export { fingerprint, fingerprintBytes, FINGERPRINT_ALPHABET } from "./fingerprint.js";
export {
  encryptBackup,
  decryptBackup,
  BACKUP_MAGIC,
  BACKUP_VERSION,
  DEFAULT_ITERATIONS,
  MIN_ITERATIONS,
  MAX_ITERATIONS,
} from "./backup.js";
