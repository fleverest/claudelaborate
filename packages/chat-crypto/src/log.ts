/**
 * The membership log (SPEC.md §6): entry encoding, signature verification, and
 * a pure state machine that applies entries in order and enforces every rule
 * of §6.2 and §6.3. Every client shares this verifier.
 */
import { type Bytes, b64u, concat, fromB64u, copy, equal, expectBytes, isZero, readU32, readU64, u32, u64 } from "./bytes.js";
import { CryptoError } from "./errors.js";
import { type Identity, TYPE_ENTRY, VERSION, type VerifiedKeyBundle } from "./identity.js";
import { ROOM_ID_BYTES, type RoomKey, generateRoomKey } from "./roomkey.js";
import { sign, verify } from "./sig.js";
import { type WrapItem, wrapRoomKeys } from "./wrap.js";

export const ENTRY_BYTES = 260;
const SIGNED_BYTES = 196;
const ZERO32 = new Uint8Array(32);
const MAX_U32 = 0xffff_ffff;

export const Op = { GENESIS: 0x01, ADD: 0x02, REMOVE: 0x03, LEAVE: 0x04, REKEY: 0x05, SET_ROLE: 0x06 } as const;
export type Op = (typeof Op)[keyof typeof Op];
export const Role = { NONE: 0, MEMBER: 1, ADMIN: 2 } as const;
export type Role = (typeof Role)[keyof typeof Role];

const ROTATES: ReadonlySet<number> = new Set([Op.GENESIS, Op.ADD, Op.REMOVE, Op.REKEY]);
/** Whether `op` starts a new epoch (§6.2). */
export const rotates = (op: number): boolean => ROTATES.has(op);

/** A parsed log entry (§6.1). Parsing checks structure only. */
export interface Entry {
  roomId: Bytes;
  seq: number;
  prevHash: Bytes;
  op: number;
  signer: Bytes;
  createdAt: number;
  epoch: number;
  keyCommit: Bytes;
  subject: Bytes;
  role: number;
  /** `H(key bundle)` of the subject for GENESIS and ADD; zeros otherwise. */
  bundleHash: Bytes;
  /** Bytes 0–195, covered by `sig`. */
  signed: Bytes;
  sig: Bytes;
  /** All 260 bytes. */
  bytes: Bytes;
}

export function parseEntry(bytes: Uint8Array): Entry {
  if (!(bytes instanceof Uint8Array) || bytes.length !== ENTRY_BYTES) {
    throw new CryptoError("malformed", "a log entry is 260 bytes");
  }
  if (bytes[0] !== VERSION || bytes[1] !== TYPE_ENTRY) throw new CryptoError("malformed", "not a v1 log entry");
  return {
    roomId: bytes.slice(2, 18),
    seq: readU32(bytes, 18),
    prevHash: bytes.slice(22, 54),
    op: bytes[54],
    signer: bytes.slice(55, 87),
    createdAt: readU64(bytes, 87),
    epoch: readU32(bytes, 95),
    keyCommit: bytes.slice(99, 131),
    subject: bytes.slice(131, 163),
    role: bytes[163],
    bundleHash: bytes.slice(164, SIGNED_BYTES),
    signed: bytes.slice(0, SIGNED_BYTES),
    sig: bytes.slice(SIGNED_BYTES),
    bytes: copy(bytes),
  };
}

export interface EntryFields {
  roomId: Uint8Array;
  seq: number;
  prevHash: Uint8Array;
  op: number;
  createdAt?: number;
  epoch: number;
  keyCommit: Uint8Array;
  /** Defaults to 32 zero bytes. */
  subject?: Uint8Array;
  /** Defaults to 0. */
  role?: number;
  /** Defaults to 32 zero bytes. */
  bundleHash?: Uint8Array;
}

/**
 * Encodes and signs an entry with `identity` as `signer`. Checks field sizes
 * only; to build an entry that is valid against a log, use `prepareEntry`.
 */
export async function buildEntry(identity: Identity, fields: EntryFields): Promise<Bytes> {
  expectBytes(fields.roomId, ROOM_ID_BYTES, "roomId");
  expectBytes(fields.prevHash, 32, "prevHash");
  expectBytes(fields.keyCommit, 32, "keyCommit");
  const subject = fields.subject ?? ZERO32;
  expectBytes(subject, 32, "subject");
  const bundleHash = fields.bundleHash ?? ZERO32;
  expectBytes(bundleHash, 32, "bundleHash");
  const body = concat(
    Uint8Array.of(VERSION, TYPE_ENTRY),
    fields.roomId,
    u32(fields.seq),
    fields.prevHash,
    Uint8Array.of(fields.op),
    identity.ed25519Pub,
    u64(fields.createdAt ?? Date.now()),
    u32(fields.epoch),
    fields.keyCommit,
    subject,
    Uint8Array.of(fields.role ?? 0),
    bundleHash,
  );
  return concat(body, await sign(identity, body));
}

export const verifyEntrySignature = (entry: Entry): Promise<boolean> => verify(entry.signer, entry.sig, entry.signed);

/** `H(bundle)`, the value a GENESIS or ADD entry carries for its subject's key bundle. */
export const bundleHash = (bundle: Uint8Array): Promise<Bytes> => entryHash(bundle);

export const entryHash = async (bytes: Uint8Array): Promise<Bytes> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", copy(bytes)));

// -------------------------------------------------------------------- state

/** Membership as of some point: `b64u(ed25519_pub)` to role (1 or 2). */
export type Members = ReadonlyMap<string, number>;

/** What was true when an epoch began. */
export interface EpochInfo {
  readonly epoch: number;
  /** `op` of the rotating entry that began the epoch. */
  readonly op: number;
  /** `seq` of the rotating entry that began the epoch. */
  readonly startSeq: number;
  /** Signer of that entry; also the `signer` in the AAD of its wrap records. */
  readonly signer: Bytes;
  readonly keyCommit: Bytes;
  /** The members right after that entry: exactly who may send in this epoch (§4.4 step 3). */
  readonly members: Members;
}

/**
 * A verified log state. Immutable: `applyEntry` returns a new one. Holds only
 * plain data (Maps, arrays, byte arrays), so it survives structured clone.
 */
export interface LogState {
  readonly roomId: Bytes;
  /** `seq` of the head, or -1 for an empty log. */
  readonly seq: number;
  /** `H(head entry)`, or zeros for an empty log. Persist this with `seq` (§6.3). */
  readonly headHash: Bytes;
  /** Current epoch, 0 before GENESIS. */
  readonly epoch: number;
  readonly keyCommit: Bytes;
  readonly members: Members;
  /** True after a LEAVE until the next rotation; nobody may send (§6.2). */
  readonly rekeyPending: boolean;
  /** `epochs[n - 1]` describes epoch n. */
  readonly epochs: readonly EpochInfo[];
  /** `hashes[seq]` is the hash of entry `seq`. */
  readonly hashes: readonly Bytes[];
}

export function emptyLog(roomId: Uint8Array): LogState {
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  return {
    roomId: copy(roomId),
    seq: -1,
    headHash: new Uint8Array(32),
    epoch: 0,
    keyCommit: new Uint8Array(32),
    members: new Map(),
    rekeyPending: false,
    epochs: [],
    hashes: [],
  };
}

/** The `seq` of the verified entry whose hash is `hash`, or -1 if this log has no such entry. */
export function seqOfEntry(state: LogState, hash: Uint8Array): number {
  for (let seq = state.hashes.length - 1; seq >= 0; seq--) if (equal(state.hashes[seq], hash)) return seq;
  return -1;
}

/** The epoch in effect right after entry `seq`, or 0 if `seq` is outside the verified log. */
export function epochAtSeq(state: LogState, seq: number): number {
  if (!Number.isInteger(seq) || seq < 0 || seq > state.seq) return 0;
  let epoch = 0;
  for (const info of state.epochs) if (info.startSeq <= seq) epoch = info.epoch;
  return epoch;
}

export const roleOf = (state: LogState, pub: Uint8Array): number => state.members.get(b64u(pub)) ?? Role.NONE;

/** Information about `epoch`, or undefined if the verified log has not reached it. */
export function epochInfo(state: LogState, epoch: number): EpochInfo | undefined {
  return Number.isInteger(epoch) && epoch >= 1 ? state.epochs[epoch - 1] : undefined;
}

/** The members when `epoch` began, as raw public keys; empty if the epoch is unknown. */
export function membersAtEpochStart(state: LogState, epoch: number): Bytes[] {
  const info = epochInfo(state, epoch);
  if (!info) return [];
  return [...info.members.keys()].map(fromB64u);
}

/** "Was this key a member when epoch N began?" (§4.4 step 3). */
export function wasMemberAtEpochStart(state: LogState, pub: Uint8Array, epoch: number): boolean {
  return epochInfo(state, epoch)?.members.has(b64u(pub)) ?? false;
}

const invalid = (seq: number, why: string): CryptoError => new CryptoError("invalid_entry", `seq ${seq}: ${why}`);

/**
 * Verifies one entry against `state` and returns the state after it. Enforces,
 * in order: structure; §6.3 step 1 (room, seq, prev_hash); step 2 (signature);
 * step 3 (signer's role); step 4 (subject, role, epoch and key_commit per §6.2);
 * and the last-admin rule. Throws `malformed` or `invalid_entry`.
 */
export async function applyEntry(state: LogState, bytes: Uint8Array): Promise<LogState> {
  const entry = parseEntry(bytes);
  const seq = entry.seq;

  // §6.3 step 1.
  if (!equal(entry.roomId, state.roomId)) throw invalid(seq, "room_id does not match");
  if (seq !== state.seq + 1) throw invalid(seq, `expected seq ${state.seq + 1}`);
  if (!equal(entry.prevHash, state.headHash)) throw invalid(seq, "prev_hash does not match the previous entry");

  // §6.3 step 2.
  if (!(await verifyEntrySignature(entry))) throw new CryptoError("bad_signature", `seq ${seq}: entry signature`);

  // §6.3 steps 3 and 4.
  const signerId = b64u(entry.signer);
  const subjectId = b64u(entry.subject);
  const signerRole = state.members.get(signerId) ?? Role.NONE;
  const subjectRole = state.members.get(subjectId) ?? Role.NONE;
  const subjectIsSigner = equal(entry.subject, entry.signer);
  const subjectIsZero = isZero(entry.subject);
  const grantsRole = entry.role === Role.MEMBER || entry.role === Role.ADMIN;
  const after = new Map(state.members);

  if (seq === 0 && entry.op !== Op.GENESIS) throw invalid(seq, "the first entry must be GENESIS");
  switch (entry.op) {
    case Op.GENESIS:
      if (seq !== 0) throw invalid(seq, "GENESIS is only valid as seq 0");
      if (!subjectIsSigner) throw invalid(seq, "GENESIS subject must be the signer");
      if (entry.role !== Role.ADMIN) throw invalid(seq, "GENESIS role must be admin");
      after.set(subjectId, Role.ADMIN);
      break;
    case Op.ADD:
      if (signerRole !== Role.ADMIN) throw invalid(seq, "ADD needs an admin signer");
      if (subjectIsZero) throw invalid(seq, "ADD subject is zero");
      if (subjectRole !== Role.NONE) throw invalid(seq, "ADD subject is already a member");
      if (!grantsRole) throw invalid(seq, "ADD role must be member or admin");
      after.set(subjectId, entry.role);
      break;
    case Op.REMOVE:
      if (signerRole !== Role.ADMIN) throw invalid(seq, "REMOVE needs an admin signer");
      if (subjectRole === Role.NONE) throw invalid(seq, "REMOVE subject is not a member");
      if (subjectIsSigner) throw invalid(seq, "REMOVE cannot remove the signer; use LEAVE");
      if (entry.role !== Role.NONE) throw invalid(seq, "REMOVE role must be 0");
      after.delete(subjectId);
      break;
    case Op.LEAVE:
      if (signerRole === Role.NONE) throw invalid(seq, "LEAVE needs a member signer");
      if (!subjectIsSigner) throw invalid(seq, "LEAVE subject must be the signer");
      if (entry.role !== Role.NONE) throw invalid(seq, "LEAVE role must be 0");
      after.delete(subjectId);
      break;
    case Op.REKEY:
      if (signerRole === Role.NONE) throw invalid(seq, "REKEY needs a member signer");
      if (!subjectIsZero) throw invalid(seq, "REKEY subject must be zero");
      if (entry.role !== Role.NONE) throw invalid(seq, "REKEY role must be 0");
      break;
    case Op.SET_ROLE:
      if (signerRole !== Role.ADMIN) throw invalid(seq, "SET_ROLE needs an admin signer");
      if (subjectRole === Role.NONE) throw invalid(seq, "SET_ROLE subject is not a member");
      if (!grantsRole) throw invalid(seq, "SET_ROLE role must be member or admin");
      after.set(subjectId, entry.role);
      break;
    default:
      throw invalid(seq, `unknown op ${entry.op}`);
  }

  if (after.size > 0 && ![...after.values()].includes(Role.ADMIN)) {
    throw invalid(seq, "the room would be left without an admin");
  }
  // An entry that brings a key in commits to that key's bundle; no other entry names one.
  const addsKey = entry.op === Op.GENESIS || entry.op === Op.ADD;
  if (addsKey === isZero(entry.bundleHash)) {
    throw invalid(seq, addsKey ? "GENESIS and ADD must carry the subject's bundle hash" : "this entry must not carry a bundle hash");
  }

  const rotating = rotates(entry.op);
  let epochs = state.epochs;
  if (rotating) {
    if (state.epoch === MAX_U32 || entry.epoch !== state.epoch + 1) {
      throw invalid(seq, `a rotating entry must set epoch ${state.epoch + 1}`);
    }
    // A new key_commit: different from every earlier one, and never zero.
    if (isZero(entry.keyCommit) || state.epochs.some((info) => equal(info.keyCommit, entry.keyCommit))) {
      throw invalid(seq, "a rotating entry must carry a new key_commit");
    }
    epochs = [
      ...state.epochs,
      { epoch: entry.epoch, op: entry.op, startSeq: seq, signer: entry.signer, keyCommit: entry.keyCommit, members: after },
    ];
  } else {
    if (entry.epoch !== state.epoch) throw invalid(seq, "a non-rotating entry must repeat the epoch");
    if (!equal(entry.keyCommit, state.keyCommit)) throw invalid(seq, "a non-rotating entry must repeat the key_commit");
  }

  const headHash = await entryHash(entry.bytes);
  return {
    roomId: state.roomId,
    seq,
    headHash,
    epoch: entry.epoch,
    keyCommit: entry.keyCommit,
    members: after,
    rekeyPending: entry.op === Op.LEAVE ? true : rotating ? false : state.rekeyPending,
    epochs,
    hashes: [...state.hashes, headHash],
  };
}

/** A previously verified head (§6.3: "persist the hash of the highest entry it has verified"). */
export interface VerifiedHead {
  seq: number;
  hash: Uint8Array;
}

/**
 * Applies `entries` to `state` in order. With `pinned`, also checks that the
 * result extends that previously verified head: the entry at `pinned.seq`
 * must hash to `pinned.hash` and the log must reach at least `pinned.seq`.
 * Throws `log_fork` otherwise.
 */
export async function extendLog(state: LogState, entries: Iterable<Uint8Array>, pinned?: VerifiedHead): Promise<LogState> {
  let current = state;
  const checkPin = pinned && pinned.seq > state.seq;
  if (pinned && !checkPin && pinned.seq === state.seq && !equal(pinned.hash, state.headHash)) {
    throw new CryptoError("log_fork", "state does not match the pinned head");
  }
  for (const bytes of entries) {
    current = await applyEntry(current, bytes);
    if (checkPin && current.seq === pinned.seq && !equal(current.headHash, pinned.hash)) {
      throw new CryptoError("log_fork", `entry ${pinned.seq} differs from the one verified earlier`);
    }
  }
  if (checkPin && current.seq < pinned.seq) {
    throw new CryptoError("log_fork", `log ends at ${current.seq}, before the verified head ${pinned.seq}`);
  }
  return current;
}

/** Verifies a whole log from seq 0. See `extendLog` for `pinned`. */
export const verifyLog = (roomId: Uint8Array, entries: Iterable<Uint8Array>, pinned?: VerifiedHead): Promise<LogState> =>
  extendLog(emptyLog(roomId), entries, pinned);

// ------------------------------------------------------------------ building

export interface PreparedEntry {
  /** The signed 228-byte entry. */
  entry: Bytes;
  /** Wrap records to upload with it. */
  wraps: Bytes[];
  /** The new epoch's room key (with `raw`) if the entry rotates, else null. */
  roomKey: RoomKey | null;
  /** The state after the entry, already verified with `applyEntry`. */
  state: LogState;
  /** For GENESIS and ADD, the subject's key bundle to upload with the entry (§8.4); otherwise null. */
  bundle: Bytes | null;
}

/**
 * Builds the next entry on top of the caller's verified `state`, signed by
 * `identity`. For a rotating entry it generates the new room key and wraps it
 * to every member after the entry, taking the recipient set from the verified
 * state (§6.3). `bundleFor` must return each recipient's verified key bundle.
 * For `ADD`, `history` may hold earlier room keys (with `raw`) to hand to the
 * new member (§6.4). GENESIS and ADD need `bundleFor` to return the
 * subject's bundle even when nothing is wrapped. The result is checked with `applyEntry` before it is
 * returned, so a request the log would reject throws here.
 */
export async function prepareEntry(
  state: LogState,
  identity: Identity,
  request: {
    op: number;
    subject?: Uint8Array;
    role?: number;
    createdAt?: number;
    bundleFor?: (pub: Bytes) => VerifiedKeyBundle | undefined;
    history?: readonly RoomKey[];
  },
): Promise<PreparedEntry> {
  const { op } = request;
  const rotating = rotates(op);
  const epoch = rotating ? state.epoch + 1 : state.epoch;
  const roomKey = rotating ? await generateRoomKey(state.roomId, epoch) : null;
  const subject = op === Op.GENESIS || op === Op.LEAVE ? identity.ed25519Pub : (request.subject ?? ZERO32);
  const role = op === Op.GENESIS ? Role.ADMIN : (request.role ?? Role.NONE);
  const bundle = (pub: Bytes): VerifiedKeyBundle => {
    const found = request.bundleFor?.(pub);
    if (!found || !equal(found.ed25519Pub, pub)) throw new TypeError(`no verified key bundle for ${b64u(pub)}`);
    return found;
  };
  const carriesBundle = op === Op.GENESIS || op === Op.ADD;
  const subjectBundle = carriesBundle ? copy(bundle(copy(subject)).bytes) : null;
  const entry = await buildEntry(identity, {
    roomId: state.roomId,
    seq: state.seq + 1,
    prevHash: state.headHash,
    op,
    createdAt: request.createdAt,
    epoch,
    keyCommit: roomKey ? roomKey.commit : state.keyCommit,
    subject,
    role,
    bundleHash: subjectBundle ? await entryHash(subjectBundle) : undefined,
  });
  const next = await applyEntry(state, entry);

  if (request.history?.length && op !== Op.ADD) throw new TypeError("history keys can only be sent with ADD");
  const items: WrapItem[] = [];
  if (roomKey) {
    for (const pub of membersAtEpochStart(next, epoch)) items.push({ roomKey, recipient: bundle(pub) });
  }
  const seen = new Set<number>();
  for (const old of request.history ?? []) {
    if (old.epoch >= epoch || seen.has(old.epoch)) throw new TypeError("history keys must be distinct earlier epochs");
    const info = epochInfo(state, old.epoch);
    if (!info || !equal(info.keyCommit, old.commit)) throw new CryptoError("key_commit_mismatch", `history key for epoch ${old.epoch}`);
    seen.add(old.epoch);
    items.push({ roomKey: old, recipient: bundle(copy(subject)) });
  }
  const wraps = items.length ? await wrapRoomKeys({ roomId: state.roomId, signer: identity.ed25519Pub, items }) : [];
  return { entry, wraps, roomKey, state: next, bundle: subjectBundle };
}

/**
 * The `signer` and `expectedCommit` to pass to `unwrapRoomKey` for a wrap
 * record with `keyEpoch` that arrived with the entry at `entrySeq`, taken from
 * the verified log (§5.3, §6.4). Only rotating entries carry wraps; a wrap for
 * an earlier epoch is accepted only from an ADD entry.
 */
export function wrapContext(state: LogState, entrySeq: number, keyEpoch: number): { signer: Bytes; expectedCommit: Bytes } {
  const carrier = state.epochs.find((info) => info.startSeq === entrySeq);
  if (!carrier) throw new CryptoError("wrong_epoch", `entry ${entrySeq} is not a verified rotating entry`);
  const keyInfo = epochInfo(state, keyEpoch);
  if (!keyInfo || keyEpoch > carrier.epoch || (keyEpoch < carrier.epoch && carrier.op !== Op.ADD)) {
    throw new CryptoError("wrong_epoch", `entry ${entrySeq} cannot carry a key for epoch ${keyEpoch}`);
  }
  return { signer: carrier.signer, expectedCommit: keyInfo.keyCommit };
}
