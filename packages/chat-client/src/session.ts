/**
 * A client session for one room over one WebSocket (SPEC §4, §6, §7, §8).
 *
 * The server is treated as an untrusted relay. Membership, epochs and room
 * keys come only from the membership log as verified here from seq 0; key
 * bundles are verified against the identity the log names; every message is
 * checked with `openMessage` against the verified log. What the server says in
 * `ready`, `synced`, `ack` and `appended` frames is used only for flow control
 * and as a consistency check, never as a source of truth.
 *
 * Concurrency model:
 * - Incoming frames are handled strictly one at a time, in arrival order, on a
 *   single promise chain (`frameQueue`). All state changes happen there.
 * - Operations that write to the room (`send*`, `addMember`, `removeMember`, `leave`, `rekey`,
 *   `appendEntry`) are serialized on a second chain (`opLock`), so retries of
 *   one operation never interleave with another. Each operation retries a
 *   bounded number of times (`maxRetries`).
 * - At most one `sync` is in flight at a time (`syncLock`).
 */
import {
  type Bytes,
  CryptoError,
  type Entry,
  type Identity,
  type LogState,
  type PreparedEntry,
  type RoomKey,
  type VerifiedKeyBundle,
  applyEntry,
  authHost,
  b64u,
  buildKeyBundle,
  emptyLog,
  entryHash,
  bundleHash,
  epochAtSeq,
  epochInfo,
  equal,
  fromB64u,
  Kind,
  membersAtEpochStart,
  messageId,
  Op,
  openMessage,
  parseEntry,
  parseKeyBundle,
  peekEnvelope,
  prepareEntry,
  Role,
  sealMessage,
  signAuthResponse,
  unwrapRoomKey,
  fingerprint,
  verifyJoinRequest,
  verifyKeyBundle,
  withoutRaw,
  wrapContext,
} from "chat-crypto";
import { SessionError, type SessionErrorCode } from "./errors.js";
import { defaultSocketFactory, type SocketFactory, type SocketLike } from "./socket.js";
import { MemoryStore, type MessageCursor, type PinnedHead, type RoomStore } from "./store.js";

// ------------------------------------------------------------------ types

export type SessionState =
  /** Not connected yet. */
  | "idle"
  | "connecting"
  /** Authenticated and synced; pushed frames are live. */
  | "ready"
  /** The socket dropped; the session is reconnecting and will resync. */
  | "reconnecting"
  /** `close()` was called, or the first connect failed. */
  | "closed"
  /** This identity was removed from the room, or left it (verified in the log). */
  | "removed"
  /** A fatal verification or protocol failure; see the `error` event. */
  | "failed";

export interface ChatMessage {
  /** `b64u(msg_id)`. */
  id: string;
  /** The server's sequence number (server's claim; ordering only). */
  seq: number;
  /** The server's receive time in ms (server's claim). */
  serverTime: number;
  /** The sender's claimed clock in ms. */
  sentAt: number;
  epoch: number;
  /** The sender's identity string, `b64u(ed25519_pub)`. Verified by signature and log. */
  sender: string;
  /** True if this identity sent it. */
  own: boolean;
  kind: number;
  /** False for kinds other than text (0x01) and JSON (0x02): show as unsupported (SPEC §4.2). */
  supported: boolean;
  /** The body as text for kinds 0x01 and 0x02, else null. */
  text: string | null;
  body: Uint8Array;
  /** `b64u(parent)`, or null if the sender had seen nothing. */
  parent: string | null;
  /** True if `parent` names a message this client does not have (SPEC §4.4). */
  parentMissing: boolean;
  /** True if it came from history (`sync`) rather than as a live push. */
  history: boolean;
}

/** A message that failed a check and was discarded. */
export interface RejectedMessage {
  seq: number | null;
  /** A `CryptoErrorCode` from `openMessage`, or one of the session's own codes below. */
  code:
    | "malformed"
    | "no_key"
    | "stale_epoch"
    | "future_epoch"
    | "rekey_pending"
    | "not_current_member"
    | (string & {});
  reason: string;
  /** Unauthenticated header fields, when the envelope parsed. */
  claimedSender?: string;
  claimedEpoch?: number;
}

export type OpName = "GENESIS" | "ADD" | "REMOVE" | "LEAVE" | "REKEY" | "SET_ROLE";
const OP_NAMES: Record<number, OpName> = {
  [Op.GENESIS]: "GENESIS",
  [Op.ADD]: "ADD",
  [Op.REMOVE]: "REMOVE",
  [Op.LEAVE]: "LEAVE",
  [Op.REKEY]: "REKEY",
  [Op.SET_ROLE]: "SET_ROLE",
};

export interface MembershipEvent {
  seq: number;
  op: OpName;
  signer: string;
  /** Null for REKEY (zero subject). */
  subject: string | null;
  role: number;
  /** Epoch after the entry. */
  epoch: number;
  rekeyPending: boolean;
  /** Members after the entry: identity string to role (1 member, 2 admin). */
  members: ReadonlyMap<string, number>;
  /** True while catching up with `sync`, false for live entries and this client's own appends. */
  history: boolean;
}

export interface KeyEvent {
  epoch: number;
  /** True when a key was obtained, false when a wrap failed verification. */
  ok: boolean;
  code?: string;
  reason?: string;
}

export interface SessionEvents {
  message: ChatMessage;
  rejected: RejectedMessage;
  membership: MembershipEvent;
  key: KeyEvent;
  state: SessionState;
  /** Non-fatal problems (bad bundle, server error frames) and the fatal error that stopped the session. */
  error: SessionError;
  /** Admins only: someone asked to join (already verified). */
  joinRequest: JoinRequestInfo;
  /** Admins only: a request was approved, dismissed or replaced. `id` is the requester's identity string. */
  joinRequestClosed: { id: string };
}

/** A pending request to join, verified: signed by the key it names, for this room. */
export interface JoinRequestInfo {
  /** The requester's identity string. */
  id: string;
  /** What the requester should have told you, to compare before approving. */
  fingerprint: string;
  /** The requester's key bundle, to approve with `addMember`. */
  bundle: Uint8Array;
  /** When the requester's client made it (its own clock). */
  createdAt: number;
}

export interface SessionOptions {
  /** Base URL of the server, e.g. `https://chat.example.com`. `http(s)` becomes `ws(s)`. */
  serverUrl: string;
  /** 16 bytes, or their canonical `b64u` (22 characters). */
  roomId: Uint8Array | string;
  identity: Identity;
  /** This identity's signed key bundle. Used for GENESIS; built fresh if absent. */
  bundle?: Uint8Array;
  /** Default: a new `MemoryStore`. */
  store?: RoomStore;
  /** Default: the global `WebSocket`. */
  socketFactory?: SocketFactory;
  /**
   * Keep raw room key bytes in memory and in the store. Default true. Needed to
   * share history keys on ADD and for stores that cannot hold a `CryptoKey`.
   */
  keepRawKeys?: boolean;
  /** Messages per `sync` page (1-1000). Default 200. */
  pageSize?: number;
  /** Attempts per operation on `stale_epoch`, `rekey_required`, `log_conflict` or a dropped socket. Default 4. */
  maxRetries?: number;
  /** Timeout for one server round trip. Default 20 s. */
  requestTimeoutMs?: number;
  /** Reconnect after a dropped socket. Default true. */
  reconnect?: boolean;
  reconnectDelayMs?: number;
  maxReconnectDelayMs?: number;
  /** Interval of `ping` frames; 0 disables. Default 30 s. */
  pingIntervalMs?: number;
  /** Path of the room socket under `serverUrl`. Default `/room/{id}/ws` (the current server; SPEC §9 names `/v1/rooms/{id}/ws`). */
  roomPath?: (roomId: string) => string;
  /**
   * The hash of the room's GENESIS entry (32 bytes, or their `b64u`), as
   * carried by a room link. With it, a log that does not start with exactly
   * that entry is refused as `log_fork`, so the server cannot present a
   * different room under this ID to a client joining for the first time. May
   * also be given as part of `roomId` in the `<room>.<genesis>` form.
   */
  genesisHash?: Uint8Array | string;
  /**
   * Lets a first join go ahead with no genesis hash, trusting the server about
   * which room this is. Unsafe; for tests and tools that verify the room some
   * other way. Default false.
   */
  allowUnpinnedJoin?: boolean;
}

export interface AddMemberOptions {
  /** 1 member (default) or 2 admin. */
  role?: number;
  /**
   * Hand the new member earlier epoch keys (SPEC §6.4): `true` for every
   * earlier epoch this client holds with raw bytes, or a list of epochs.
   */
  shareHistory?: boolean | number[];
  /** If given, the bundle must be for this identity string. */
  expectedId?: string;
}

/** A request for `appendEntry`: the low-level way to append any log entry. */
export interface EntryRequest {
  op: number;
  subject?: Uint8Array;
  role?: number;
  /** Bundles to use for this entry in addition to the verified ones (e.g. the subject of an ADD). */
  bundles?: VerifiedKeyBundle[];
  /** Earlier room keys to hand to the subject of an ADD. */
  history?: RoomKey[];
  /** For ADD: share every earlier epoch key held with raw bytes (`true`), or the listed epochs. */
  shareHistory?: boolean | number[];
}

export interface AppendResult {
  seq: number;
  epoch: number;
  hash: string;
}

type Frame = Record<string, unknown>;
type Handler<T> = (value: T) => void;

interface PendingRequest {
  /** Runs inside the frame queue when the reply arrives; its result resolves the request. */
  onReply(frame: Frame): Promise<unknown>;
  resolve(value: unknown): void;
  reject(error: unknown): void;
  timer: ReturnType<typeof setTimeout>;
}

const ZERO16 = new Uint8Array(16);
const FATAL: ReadonlySet<string> = new Set(["invalid_log", "log_fork", "log_incomplete", "protocol", "auth_failed", "not_member", "removed", "genesis_required"]);

const num = (value: unknown): number | null => (Number.isSafeInteger(value) && (value as number) >= 0 ? (value as number) : null);

export function decodeRoomId(roomId: Uint8Array | string): Bytes {
  const bytes = typeof roomId === "string" ? fromB64u(roomId) : new Uint8Array(roomId);
  if (bytes.length !== 16) throw new SessionError("bad_argument", "a room ID is 16 bytes");
  return bytes;
}

/**
 * Splits a room reference, `<room id>` or `<room id>.<genesis hash>` (both
 * canonical `b64u`), as found in room links and on the command line.
 */
export function parseRoomRef(text: string): { roomId: string; genesisHash: string | null } {
  const [roomId, genesisHash, ...rest] = text.trim().split(".");
  const canonical = (value: string | undefined, length: number): boolean => {
    try {
      return value !== undefined && fromB64u(value).length === length;
    } catch {
      return false;
    }
  };
  if (rest.length > 0 || !canonical(roomId, 16) || (genesisHash !== undefined && !canonical(genesisHash, 32))) {
    throw new SessionError("bad_argument", "not a room reference (<room id> or <room id>.<genesis hash>)");
  }
  return { roomId, genesisHash: genesisHash ?? null };
}

/** The inverse of `parseRoomRef`. */
export function formatRoomRef(roomId: string, genesisHash?: string | null): string {
  return genesisHash ? `${roomId}.${genesisHash}` : roomId;
}

/** A fresh random room ID, as canonical `b64u`. */
export function newRoomId(): string {
  return b64u(crypto.getRandomValues(new Uint8Array(16)));
}

/** Builds the WebSocket URL for a room. */
export function roomSocketUrl(serverUrl: string, roomId: string, roomPath?: (roomId: string) => string): string {
  const url = new URL(serverUrl);
  if (url.protocol === "http:") url.protocol = "ws:";
  else if (url.protocol === "https:") url.protocol = "wss:";
  else if (url.protocol !== "ws:" && url.protocol !== "wss:") throw new SessionError("bad_argument", "serverUrl must be http(s) or ws(s)");
  const base = url.pathname.replace(/\/+$/, "");
  url.pathname = base + (roomPath ? roomPath(roomId) : `/room/${encodeURIComponent(roomId)}/ws`);
  url.search = "";
  url.hash = "";
  return url.toString();
}

// ---------------------------------------------------------------- session

export class RoomSession {
  readonly roomId: Bytes;
  /** `b64u(roomId)`. */
  readonly roomIdText: string;
  /** The socket URL; the auth `host` is taken from this, never from the server. */
  readonly url: string;
  readonly identity: Identity;
  readonly store: RoomStore;

  private readonly factory: SocketFactory;
  private readonly keepRaw: boolean;
  private readonly pageSize: number;
  private readonly maxRetries: number;
  private readonly timeoutMs: number;
  private readonly reconnectEnabled: boolean;
  private readonly reconnectDelayMs: number;
  private readonly maxReconnectDelayMs: number;
  private readonly pingIntervalMs: number;
  private readonly ownBundleBytes: Uint8Array | undefined;

  private log: LogState;
  private pinned: PinnedHead | null = null;
  private cursor: MessageCursor = { seq: 0, lastMsgId: null };
  private readonly keys = new Map<number, RoomKey>();
  private readonly bundles = new Map<string, VerifiedKeyBundle>();
  /** IDs of envelopes received but not readable (no key): they are not "missing" as parents. */
  private readonly unreadable = new Set<string>();
  /** `b64u(H(entry))` to seq for every entry verified in this session, to recognise an own append whose reply was lost. */
  private readonly verifiedHashes = new Map<string, number>();
  private loaded: Promise<void> | null = null;

  private _state: SessionState = "idle";
  private fatalError: SessionError | null = null;
  private ws: SocketLike | null = null;
  private wsGen = 0;
  private phase: "none" | "challenge" | "auth" | "ready" = "none";
  private handshake: { resolve(frame: Frame): void; reject(error: unknown): void } | null = null;
  private frameQueue: Promise<void> = Promise.resolve();
  private opLock: Promise<unknown> = Promise.resolve();
  private syncLock: Promise<unknown> = Promise.resolve();
  private readonly pending = new Map<string, PendingRequest>();
  private syncWaiter: { resolve(frame: Frame): void; reject(error: unknown): void; msgAfter: number; id: string } | null = null;
  private syncCounter = 0;
  /** True once a full sync has finished on the current socket; pushed frames are then handled as they arrive. */
  private live = false;
  /**
   * Messages the server pushed while a sync was in flight, with the log head
   * this client had when each arrived. They are live messages, not history,
   * and are checked as such once the sync has finished.
   */
  private pushedDuringSync: { frame: Frame; headSeq: number }[] = [];
  /** Pushed messages naming a log head this client does not have yet, retried after a resync. */
  private deferredFuture: { frame: Frame; headSeq: number }[] = [];
  /** Who was a member, and whether the room was rekey-pending, right after each verified entry. */
  private readonly snapshots: { members: ReadonlyMap<string, number>; rekeyPending: boolean }[] = [];
  private cidCounter = 0;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private lastFrameAt = 0;
  private connectInFlight = false;
  private readonly handlers: { [K in keyof SessionEvents]: Set<Handler<SessionEvents[K]>> } = {
    message: new Set(),
    rejected: new Set(),
    membership: new Set(),
    key: new Set(),
    state: new Set(),
    error: new Set(),
    joinRequest: new Set(),
    joinRequestClosed: new Set(),
  };

  private readonly allowUnpinnedJoin: boolean;
  /** The GENESIS hash this session was told to expect, if any. */
  private readonly expectedGenesis: Bytes | null;
  /** The hash of the verified GENESIS entry, once seen. */
  private genesis: Bytes | null = null;

  /** `b64u` hash of the room's verified GENESIS entry, for building room links; null before the log is verified. */
  get genesisHash(): string | null {
    return this.genesis ? b64u(this.genesis) : null;
  }

  constructor(options: SessionOptions) {
    let expected: Uint8Array | string | null = options.genesisHash ?? null;
    if (typeof options.roomId === "string" && options.roomId.includes(".")) {
      const ref = parseRoomRef(options.roomId);
      if (expected !== null && (typeof expected === "string" ? expected : b64u(expected)) !== ref.genesisHash) {
        throw new SessionError("bad_argument", "genesisHash disagrees with the room reference");
      }
      expected = ref.genesisHash;
      options = { ...options, roomId: ref.roomId };
    }
    if (typeof expected === "string") expected = fromB64u(expected);
    if (expected !== null && expected.length !== 32) throw new SessionError("bad_argument", "genesisHash must be 32 bytes");
    this.expectedGenesis = expected ? new Uint8Array(expected) : null;
    this.allowUnpinnedJoin = options.allowUnpinnedJoin === true;
    this.roomId = decodeRoomId(options.roomId);
    this.roomIdText = b64u(this.roomId);
    this.identity = options.identity;
    this.store = options.store ?? new MemoryStore();
    this.factory = options.socketFactory ?? defaultSocketFactory;
    this.url = roomSocketUrl(options.serverUrl, this.roomIdText, options.roomPath);
    this.keepRaw = options.keepRawKeys ?? true;
    this.pageSize = Math.min(Math.max(options.pageSize ?? 200, 1), 1000);
    this.maxRetries = Math.max(options.maxRetries ?? 4, 1);
    this.timeoutMs = options.requestTimeoutMs ?? 20_000;
    this.reconnectEnabled = options.reconnect ?? true;
    this.reconnectDelayMs = options.reconnectDelayMs ?? 500;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 30_000;
    this.pingIntervalMs = options.pingIntervalMs ?? 30_000;
    this.ownBundleBytes = options.bundle;
    this.log = emptyLog(this.roomId);
  }

  // ------------------------------------------------------------ public API

  get state(): SessionState {
    return this._state;
  }
  /** This identity's string. */
  get me(): string {
    return this.identity.id;
  }
  /** The verified log state (immutable snapshot). */
  get logState(): LogState {
    return this.log;
  }
  get epoch(): number {
    return this.log.epoch;
  }
  /** Current members, identity string to role, from the verified log. */
  get members(): ReadonlyMap<string, number> {
    return this.log.members;
  }
  get rekeyPending(): boolean {
    return this.log.rekeyPending;
  }
  /** The fatal error that stopped the session, if any. */
  get error(): SessionError | null {
    return this.fatalError;
  }
  /** Epochs whose room key this client holds and has checked against the log. */
  get availableEpochs(): number[] {
    return [...this.keys.keys()].filter((epoch) => this.keyFor(epoch) !== null).sort((a, b) => a - b);
  }
  /** The verified key bundle of a member, if known. */
  bundleOf(id: string): VerifiedKeyBundle | undefined {
    return this.bundles.get(id);
  }

  /** Subscribes to an event. Returns a function that unsubscribes. */
  on<K extends keyof SessionEvents>(event: K, handler: Handler<SessionEvents[K]>): () => void {
    this.handlers[event].add(handler);
    return () => this.handlers[event].delete(handler);
  }

  /** Joins an existing room: connects, authenticates and syncs. Fails with `no_room` if the room has no log. */
  connect(): Promise<void> {
    return this.start("join");
  }

  /**
   * Creates the room (connect, then GENESIS) if its log is empty; if this
   * client already belongs to it, behaves like `connect`.
   */
  create(): Promise<void> {
    return this.start("create");
  }

  /** Closes the socket and stops reconnecting. Pending operations fail with `closed`. */
  close(): void {
    if (this._state === "closed" || this._state === "failed" || this._state === "removed") return;
    this.setState("closed");
    this.teardown(new SessionError("closed", "session closed"));
  }

  /** Sends a text message (kind 0x01). */
  sendText(text: string): Promise<ChatMessage> {
    return this.sendPayload(Kind.TEXT, new TextEncoder().encode(text));
  }

  /** Sends a JSON message (kind 0x02). */
  sendJson(value: unknown): Promise<ChatMessage> {
    const text = JSON.stringify(value);
    if (text === undefined) throw new SessionError("bad_argument", "value is not JSON-serializable");
    return this.sendPayload(Kind.JSON, new TextEncoder().encode(text));
  }

  /**
   * Sends a payload of any kind. Seals under the newest epoch (appending REKEY
   * first if the room is rekey-pending) with `parent` set to the newest
   * message received, and retries on `stale_epoch`, `rekey_required` and
   * dropped sockets after resyncing.
   */
  sendPayload(kind: number, body: Uint8Array): Promise<ChatMessage> {
    return this.exclusive(async () => {
      let lastError: unknown = null;
      type Sealed = { envelope: Bytes; msgId: Bytes; epoch: number; parent: string | null; head: Bytes };
      let sealed: Sealed | null = null;
      for (let attempt = 0; attempt < this.maxRetries; attempt++) {
        await this.ensureReady();
        let current: Sealed | null = null;
        try {
          // §4.3 step 1: rotate first if the room is rekey-pending. Also rotate if
          // this client never got a usable key for the current epoch (a member
          // rotated to a key it could not open): it needs no old key to make a new one.
          if (this.log.rekeyPending || !this.keyFor(this.log.epoch)) await this.appendOnce({ op: Op.REKEY });
          const roomKey = this.keyFor(this.log.epoch);
          if (!roomKey) throw new SessionError("no_key", `no verified room key for epoch ${this.log.epoch}`);
          // Re-seal only if the log moved; after a dropped socket the same
          // envelope is resent so that a stored copy answers `duplicate`.
          if (!sealed || !equal(sealed.head, this.log.headHash)) {
            const parent = this.cursor.lastMsgId;
            const result = await sealMessage({
              identity: this.identity,
              roomKey,
              kind,
              body,
              parent: parent ? fromB64u(parent) : ZERO16,
              logHead: this.log.headHash,
            });
            sealed = { ...result, epoch: this.log.epoch, parent, head: this.log.headHash };
          }
          const sent = (current = sealed);
          return (await this.request({ t: "send", env: b64u(sent.envelope) }, async (frame) => {
            if (frame.t === "ack") return this.onOwnAck(frame, sent, kind, body);
            throw this.serverError(frame);
          })) as ChatMessage;
        } catch (error) {
          lastError = error;
          const code = (error as SessionError).code;
          if (code === "duplicate" && current) {
            // Our exact envelope is already stored (an earlier attempt's ack was lost).
            const id = b64u(current.msgId);
            const seen = Boolean(await this.store.hasSeen(id));
            if (!seen) await this.store.markSeen(id);
            // Already delivered (e.g. via sync after a reconnect) unless unseen.
            return this.ownMessage(current.msgId, 0, Date.now(), current.epoch, kind, body, current.parent, !seen);
          }
          if (code === "stale_epoch" || code === "stale_log" || code === "rekey_required" || code === "log_conflict") {
            await this.resync();
            continue;
          }
          if (code === "rate_limited") {
            await new Promise((resolve) => setTimeout(resolve, 1_000 * (attempt + 1)));
            continue;
          }
          if (code === "disconnected" || code === "timeout") continue;
          throw error;
        }
      }
      throw new SessionError("retries_exhausted", "send did not succeed", { cause: lastError });
    });
  }

  /**
   * Adds a member (ADD, SPEC §6.2): verifies their bundle, rotates the room
   * key and wraps it for every member of this client's verified state plus
   * the new one, optionally handing over earlier epoch keys (§6.4).
   */
  async addMember(bundle: Uint8Array | string, options: AddMemberOptions = {}): Promise<AppendResult & { member: string }> {
    const bytes = typeof bundle === "string" ? fromB64u(bundle.trim()) : bundle;
    const parsed = parseKeyBundle(bytes);
    const id = b64u(parsed.ed25519Pub);
    if (options.expectedId !== undefined && options.expectedId !== id) {
      throw new SessionError("bad_argument", "the bundle is not for the expected identity");
    }
    const verified = await verifyKeyBundle(bytes, { expected: parsed.ed25519Pub, previous: this.bundles.get(id) ?? null });
    const role = options.role ?? Role.MEMBER;
    const result = await this.appendEntry({
      op: Op.ADD,
      subject: verified.ed25519Pub,
      role,
      bundles: [verified],
      shareHistory: options.shareHistory,
    });
    return { ...result, member: id };
  }

  /** Rotates the room key (REKEY). */
  rekey(): Promise<AppendResult> {
    return this.appendEntry({ op: Op.REKEY });
  }

  /**
   * Removes a member (REMOVE, SPEC §6.2). Only an admin can, and not
   * themselves (use `leave`). One log entry carries the removal and the
   * rotation: a fresh room key for the next epoch, wrapped for every member
   * who remains according to this client's verified log (never the server's
   * word), uploaded with the entry so the server applies both atomically.
   *
   * On `log_conflict` (another member appended first) the client resyncs and
   * rebuilds the entry on the new verified state with a new key. If the
   * member is no longer in the verified state at that point (someone else
   * removed them, or they left), it fails with `not_a_member`: the removal
   * already happened, and nobody but the remaining members received the key
   * that rotation introduced. If the server stored this client's entry but
   * the reply was lost, the entry is recognised in the verified log after
   * reconnecting and returned as the result.
   *
   * @param member the member's identity string (`b64u(ed25519_pub)`) or raw 32-byte public key
   */
  async removeMember(member: string | Uint8Array): Promise<AppendResult & { member: string }> {
    let subject: Uint8Array;
    try {
      subject = typeof member === "string" ? fromB64u(member.trim()) : new Uint8Array(member);
    } catch {
      throw new SessionError("bad_argument", "a member is given as an identity string (b64u of the Ed25519 key)");
    }
    if (subject.length !== 32) throw new SessionError("bad_argument", "a member is a 32-byte Ed25519 public key");
    const id = b64u(subject);
    const result = await this.appendWithRetries(() => {
      if (id === this.identity.id) throw new SessionError("bad_argument", "an admin cannot remove themselves; use leave()");
      if (roleOfMe(this.log, this.identity.id) !== Role.ADMIN) throw new SessionError("not_admin", "only an admin can remove a member");
      if (!this.log.members.has(id)) throw new SessionError("not_a_member", `${id} is not a member of the room (already removed, or left)`);
      return { op: Op.REMOVE, subject, role: Role.NONE };
    }, "remove");
    return { ...result, member: id };
  }

  /**
   * Makes a member an admin (SET_ROLE with role 2, SPEC §6.2). Only an admin
   * can. Changes nothing else: the caller stays an admin, every admin has the
   * same powers, and the room key is not rotated (a role does not change who
   * can read). Fails with `not_a_member` if the member is not in the verified
   * log, and with `already_admin` if they are an admin already (for instance
   * because another admin promoted them first).
   *
   * @param member the member's identity string (`b64u(ed25519_pub)`) or raw 32-byte public key
   */
  /**
   * Admins only: the pending requests to join, oldest first. Each is checked
   * (signed by the key it names, for this room) and anything that fails is
   * left out. A request proves only that its key asked: approve one only for
   * a fingerprint someone gave you directly.
   */
  async joinRequests(): Promise<JoinRequestInfo[]> {
    await this.ensureReady();
    const frame = (await this.request({ t: "requests" }, async (reply) => {
      if (reply.t === "requests") return reply;
      throw this.serverError(reply);
    })) as Frame;
    const list = Array.isArray(frame.requests) ? frame.requests : [];
    const out: JoinRequestInfo[] = [];
    for (const item of list) {
      const info = await this.verifyRequest(item);
      if (info) out.push(info);
    }
    return out;
  }

  /** Admins only: approves a request, i.e. adds the key it names (same as `addMember` with its bundle). */
  approveRequest(request: JoinRequestInfo, options: Omit<AddMemberOptions, "expectedId"> = {}) {
    return this.addMember(request.bundle, { ...options, expectedId: request.id });
  }

  /** Admins only: drops a pending request without adding the key. */
  async dismissRequest(member: string | Uint8Array): Promise<void> {
    await this.ensureReady();
    const pub = typeof member === "string" ? fromB64u(member) : member;
    await this.request({ t: "dismiss", pub: b64u(pub) }, async (reply) => {
      if (reply.t === "dismissed") return;
      throw this.serverError(reply);
    });
  }

  private async verifyRequest(value: unknown): Promise<JoinRequestInfo | null> {
    try {
      if (typeof value !== "string") throw new CryptoError("malformed", "request is not a string");
      const request = await verifyJoinRequest(fromB64u(value), this.roomId);
      return { id: b64u(request.pub), fingerprint: await fingerprint(request.pub), bundle: request.bundle.bytes, createdAt: request.createdAt };
    } catch (error) {
      this.emit("error", new SessionError("bad_request", `a join request did not verify: ${(error as Error).message}`));
      return null;
    }
  }

  async makeAdmin(member: string | Uint8Array): Promise<AppendResult & { member: string }> {
    let subject: Uint8Array;
    try {
      subject = typeof member === "string" ? fromB64u(member.trim()) : new Uint8Array(member);
    } catch {
      throw new SessionError("bad_argument", "a member is given as an identity string (b64u of the Ed25519 key)");
    }
    if (subject.length !== 32) throw new SessionError("bad_argument", "a member is a 32-byte Ed25519 public key");
    const id = b64u(subject);
    const result = await this.appendWithRetries(() => {
      if (roleOfMe(this.log, this.identity.id) !== Role.ADMIN) throw new SessionError("not_admin", "only an admin can make someone an admin");
      const current = this.log.members.get(id);
      if (current === undefined) throw new SessionError("not_a_member", `${id} is not a member of the room`);
      if (current === Role.ADMIN) throw new SessionError("already_admin", `${id} is already an admin`);
      return { op: Op.SET_ROLE, subject, role: Role.ADMIN };
    }, "make admin");
    return { ...result, member: id };
  }

  /**
   * Leaves the room (LEAVE, SPEC §6.2). Does not rotate the key: the room
   * becomes rekey-pending, and the next member to send appends a REKEY first,
   * so nothing is sent under a key this identity still holds. The session
   * ends in the `removed` state. The last admin of a room that has other
   * members cannot leave (fails with `last_admin`); promote someone first.
   */
  leave(): Promise<AppendResult> {
    return this.appendWithRetries(() => {
      const me = this.identity.id;
      if (!this.log.members.has(me)) throw new SessionError("not_a_member", "this identity is not a member of the room");
      const others = [...this.log.members].filter(([id]) => id !== me);
      if (this.log.members.get(me) === Role.ADMIN && others.length > 0 && !others.some(([, role]) => role === Role.ADMIN)) {
        throw new SessionError("last_admin", "the last admin cannot leave a room with other members; make someone else an admin first");
      }
      return { op: Op.LEAVE };
    }, "leave");
  }

  /**
   * Appends a log entry built on this client's verified state (the code path
   * ADD, REKEY, REMOVE and LEAVE use; SET_ROLE can use it too). For a
   * rotating entry the new key is wrapped for every member after the entry,
   * taken from the verified log, with their verified bundles. Retries on
   * `log_conflict` after resyncing.
   */
  appendEntry(request: EntryRequest): Promise<AppendResult> {
    return this.appendWithRetries(() => request, "append");
  }

  /**
   * Runs one append under the operation lock, retrying on `log_conflict`
   * (after a resync) and on dropped sockets. `build` is called before every
   * attempt, on the verified state current at that moment, so preconditions
   * are re-checked after each resync; every attempt builds a new entry (and,
   * for a rotation, a new key). An attempt whose reply was lost but which the
   * verified log shows was stored is the result.
   */
  private appendWithRetries(build: () => EntryRequest, what: string): Promise<AppendResult> {
    return this.exclusive(async () => {
      let lastError: unknown = null;
      // Entries uploaded by earlier attempts whose reply was lost (dropped socket, timeout).
      const uploaded: AppendResult[] = [];
      for (let attempt = 0; attempt < this.maxRetries; attempt++) {
        await this.ensureReady();
        // If an earlier attempt was stored after all, the verified log now holds it: that is the result.
        const landed = uploaded.find((sent) => this.verifiedHashes.get(sent.hash) === sent.seq);
        if (landed) return landed;
        try {
          return await this.appendOnce(build(), (sent) => uploaded.push(sent));
        } catch (error) {
          lastError = error;
          const code = (error as SessionError).code;
          if (code === "log_conflict") {
            await this.resync();
            continue;
          }
          if (code === "rate_limited") {
            await new Promise((resolve) => setTimeout(resolve, 1_000 * (attempt + 1)));
            continue;
          }
          if (code === "disconnected" || code === "timeout") continue;
          throw error;
        }
      }
      throw new SessionError("retries_exhausted", `${what} did not succeed`, { cause: lastError });
    });
  }

  /** Re-requests the log and any newer messages from the server, and waits until they are processed. */
  resync(): Promise<void> {
    return this.syncAll();
  }

  // ------------------------------------------------------------- lifecycle

  private async start(mode: "join" | "create"): Promise<void> {
    if (this._state !== "idle" && this._state !== "closed") {
      throw new SessionError("bad_argument", `cannot connect in state ${this._state}`);
    }
    this.fatalError = null;
    this.setState("connecting");
    try {
      await this.connectOnce(mode);
      this.setState("ready");
    } catch (error) {
      const failure = this.asSessionError(error);
      if ((this._state as SessionState) === "connecting") {
        if (FATAL.has(failure.code)) this.fail(failure);
        else {
          this.setState("closed");
          this.teardown(failure);
        }
      }
      throw failure;
    }
  }

  private async loadState(): Promise<void> {
    this.loaded ??= (async () => {
      this.pinned = (await this.store.getPinnedHead()) ?? null;
      this.cursor = (await this.store.getCursor()) ?? { seq: 0, lastMsgId: null };
      for (const key of await this.store.getRoomKeys()) {
        if (equal(key.roomId, this.roomId)) this.keys.set(key.epoch, key);
      }
      for (const bytes of await this.store.getBundles()) {
        try {
          const parsed = parseKeyBundle(bytes);
          const id = b64u(parsed.ed25519Pub);
          const verified = await verifyKeyBundle(bytes, { expected: parsed.ed25519Pub });
          const known = this.bundles.get(id);
          if (!known || verified.createdAt > known.createdAt) this.bundles.set(id, verified);
        } catch {
          // A stored bundle that does not verify is ignored.
        }
      }
    })();
    return this.loaded;
  }

  /** Opens a socket, authenticates, creates the room if asked, and syncs fully. */
  private mode: "join" | "create" = "join";

  private async connectOnce(mode: "join" | "create"): Promise<void> {
    this.connectInFlight = true;
    try {
      await this.connectSteps(mode);
    } finally {
      this.connectInFlight = false;
    }
  }

  private async connectSteps(mode: "join" | "create"): Promise<void> {
    this.mode = mode;
    await this.loadState();
    // A first join needs something to check the room against (SPEC §6.3). Later
    // connects have the pinned head; a creator makes the first entry itself.
    if (mode === "join" && !this.pinned && !this.expectedGenesis && !this.allowUnpinnedJoin) {
      throw new SessionError("genesis_required", "joining a room for the first time needs the whole room link, including the room check after the dot (<room-id>.<room-check>)");
    }
    const gen = ++this.wsGen;
    this.live = false;
    this.pushedDuringSync = [];
    const ws = await this.factory(this.url);
    if (gen !== this.wsGen) {
      ws.close(1000, "superseded");
      throw new SessionError("closed", "connection superseded");
    }
    this.ws = ws;
    this.phase = "challenge";
    const ready = new Promise<Frame>((resolve, reject) => (this.handshake = { resolve, reject }));
    ws.addEventListener("message", (event: { data: unknown }) => {
      if (gen === this.wsGen) this.enqueue(() => this.onRaw(event.data));
    });
    ws.addEventListener("close", (event: { code?: number; reason?: string }) => {
      if (gen === this.wsGen) this.enqueue(() => this.onSocketClosed(gen, event.code ?? 1006, event.reason ?? ""));
    });
    ws.addEventListener("error", () => {
      // A close event follows.
    });

    const readyFrame = await this.withTimeout(ready, "authentication");
    this.handshake = null;
    this.reconnectAttempts = 0;
    this.startPing();

    const head = readyFrame.log_head;
    if (head === null || head === undefined) {
      if (this.pinned) throw new SessionError("log_fork", "the server shows an empty log, but this client verified one");
      if (mode !== "create") throw new SessionError("no_room", "the room has no log; create it first");
      await this.syncAll();
      if (this.log.seq === -1) await this.appendOnce({ op: Op.GENESIS });
    }
    await this.syncAll();
  }

  private scheduleReconnect(): void {
    if (!this.reconnectEnabled) {
      this.setState("closed");
      this.teardown(new SessionError("disconnected", "socket closed"));
      return;
    }
    this.setState("reconnecting");
    const delay = Math.min(this.maxReconnectDelayMs, this.reconnectDelayMs * 2 ** Math.min(this.reconnectAttempts, 16));
    this.reconnectAttempts++;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this._state !== "reconnecting") return;
      this.connectOnce("join").then(
        () => {
          if (this._state === "reconnecting") this.setState("ready");
        },
        (error) => {
          const failure = this.asSessionError(error);
          if (FATAL.has(failure.code)) this.fail(failure);
          else if (this._state === "reconnecting") {
            this.dropSocket();
            this.scheduleReconnect();
          }
        },
      );
    }, delay * (0.75 + Math.random() * 0.5));
  }

  /** Forgets the current socket (without waiting for its close event) and fails requests on it. */
  private dropSocket(error = new SessionError("disconnected", "socket closed")): void {
    this.wsGen++;
    this.stopPing();
    const ws = this.ws;
    this.ws = null;
    this.phase = "none";
    this.live = false;
    try {
      ws?.close(1000, "client closing");
    } catch {
      // already closed
    }
    this.handshake?.reject(error);
    this.handshake = null;
    this.syncWaiter?.reject(error);
    this.syncWaiter = null;
    for (const [cid, pending] of this.pending) {
      clearTimeout(pending.timer);
      pending.reject(error);
      this.pending.delete(cid);
    }
  }

  private teardown(error: SessionError): void {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.dropSocket(error);
    this.stateWaiters.forEach((waiter) => waiter.reject(error));
    this.stateWaiters.clear();
  }

  private fail(error: SessionError): void {
    if (this._state === "failed" || this._state === "removed") return;
    this.fatalError = error;
    this.setState(error.code === "removed" ? "removed" : "failed");
    this.emit("error", error);
    this.teardown(error);
  }

  private async onSocketClosed(gen: number, code: number, reason: string): Promise<void> {
    if (gen !== this.wsGen) return;
    const error =
      code === 4403
        ? new SessionError("not_member", `server refused this key (${reason || "4403"})`)
        : code === 4404
          ? new SessionError("no_room", "the room does not exist; create it first")
          : code === 4410
            ? new SessionError("old_room", "this room was made with an older, incompatible version and cannot be used; create a new one")
          : code === 4405
            ? new SessionError("create_closed", "this server is not letting new rooms be created by this key right now; you can still join rooms you are invited to")
          : code === 4401
          ? new SessionError("auth_failed", `authentication failed (${reason || "4401"})`)
          : new SessionError("disconnected", `socket closed (${code})`);
    this.dropSocket(error);
    if (this._state === "closed" || this._state === "failed" || this._state === "removed") return;
    if (code === 4403 || code === 4404 || code === 4405 || code === 4410) return this.fail(error);
    if (code === 4401 && this.reconnectAttempts >= 3) return this.fail(error);
    if (this._state === "connecting" || this.connectInFlight) return; // the connect attempt reports the failure
    this.scheduleReconnect();
  }

  private startPing(): void {
    this.stopPing();
    this.lastFrameAt = Date.now();
    if (this.pingIntervalMs <= 0) return;
    this.pingTimer = setInterval(() => {
      if (Date.now() - this.lastFrameAt > this.pingIntervalMs * 2.5) {
        // Nothing heard, not even a pong: treat the socket as dead.
        const gen = this.wsGen;
        this.enqueue(() => this.onSocketClosed(gen, 1006, "ping timeout"));
        return;
      }
      this.post({ t: "ping" });
    }, this.pingIntervalMs);
  }

  private stopPing(): void {
    if (this.pingTimer) clearInterval(this.pingTimer);
    this.pingTimer = null;
  }

  // ------------------------------------------------------- state & helpers

  private readonly stateWaiters = new Set<{ resolve(): void; reject(error: unknown): void }>();

  private setState(state: SessionState): void {
    if (this._state === state) return;
    this._state = state;
    if (state === "ready") {
      this.stateWaiters.forEach((waiter) => waiter.resolve());
      this.stateWaiters.clear();
    }
    this.emit("state", state);
  }

  /** Resolves when the session is connected and synced; throws if it has stopped. */
  private ensureReady(): Promise<void> {
    if (this.fatalError) return Promise.reject(this.fatalError);
    if (this._state === "ready") return Promise.resolve();
    if (this._state !== "reconnecting" && this._state !== "connecting") return Promise.reject(new SessionError("closed", `session is ${this._state}`));
    return new Promise<void>((resolve, reject) => {
      const waiter = { resolve: () => (clearTimeout(timer), resolve()), reject: (e: unknown) => (clearTimeout(timer), reject(e)) };
      const timer = setTimeout(() => {
        this.stateWaiters.delete(waiter);
        reject(new SessionError("timeout", "not reconnected in time"));
      }, this.timeoutMs * 3);
      this.stateWaiters.add(waiter);
    });
  }

  private emit<K extends keyof SessionEvents>(event: K, value: SessionEvents[K]): void {
    for (const handler of [...this.handlers[event]]) {
      try {
        handler(value);
      } catch {
        // A throwing handler must not break the session.
      }
    }
  }

  private enqueue(task: () => Promise<void> | void): Promise<void> {
    const run = this.frameQueue.then(task).catch((error: unknown) => {
      const failure = this.asSessionError(error);
      if (FATAL.has(failure.code)) this.fail(failure);
      else this.emit("error", failure);
    });
    this.frameQueue = run;
    return run;
  }

  private exclusive<T>(task: () => Promise<T>): Promise<T> {
    const run = this.opLock.then(task, task);
    this.opLock = run.catch(() => undefined);
    return run;
  }

  private withTimeout<T>(promise: Promise<T>, what: string): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => reject(new SessionError("timeout", `${what} timed out`)), this.timeoutMs);
      promise.then(
        (value) => (clearTimeout(timer), resolve(value)),
        (error) => (clearTimeout(timer), reject(error)),
      );
    });
  }

  private asSessionError(error: unknown): SessionError {
    if (error instanceof SessionError) return error;
    if (error instanceof CryptoError) return new SessionError(error.code, error.message, { cause: error });
    return new SessionError("internal", error instanceof Error ? error.message : String(error), { cause: error });
  }

  private serverError(frame: Frame): SessionError {
    const code = typeof frame.code === "string" ? frame.code : "server_error";
    return new SessionError(code, typeof frame.message === "string" ? frame.message : "server error");
  }

  private post(frame: Frame): void {
    if (!this.ws) throw new SessionError("disconnected", "no socket");
    try {
      this.ws.send(JSON.stringify(frame));
    } catch (error) {
      throw new SessionError("disconnected", "socket send failed", { cause: error });
    }
  }

  /** Sends a frame with a fresh `cid` and waits for the `ack`/`appended`/`error` that echoes it. */
  private request(frame: Frame, onReply: (frame: Frame) => Promise<unknown>): Promise<unknown> {
    const cid = `c${++this.cidCounter}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(cid);
        reject(new SessionError("timeout", `no reply to ${String(frame.t)}`));
      }, this.timeoutMs);
      this.pending.set(cid, { onReply, resolve, reject, timer });
      try {
        this.post({ ...frame, cid });
      } catch (error) {
        clearTimeout(timer);
        this.pending.delete(cid);
        reject(error);
      }
    });
  }

  /** The room key for `epoch`, only if it matches the verified log's `key_commit` for that epoch. */
  private keyFor(epoch: number): RoomKey | null {
    const key = this.keys.get(epoch);
    const info = epochInfo(this.log, epoch);
    return key && info && equal(key.commit, info.keyCommit) && equal(key.roomId, this.roomId) ? key : null;
  }

  private async keepKey(key: RoomKey): Promise<void> {
    const kept = this.keepRaw ? key : withoutRaw(key);
    this.keys.set(kept.epoch, kept);
    await this.store.putRoomKey(kept);
  }

  private async ownBundle(): Promise<VerifiedKeyBundle> {
    const known = this.bundles.get(this.identity.id);
    const bytes = this.ownBundleBytes ?? (known ? known.bytes : await buildKeyBundle(this.identity));
    const verified = await verifyKeyBundle(bytes, { expected: this.identity.ed25519Pub });
    if (!equal(verified.x25519Pub, this.identity.x25519.pub)) {
      throw new SessionError("bad_argument", "the bundle does not carry this identity's current X25519 key");
    }
    return verified;
  }

  // ------------------------------------------------------------------ sync

  /** Runs `sync` pages until the server reports no more messages, then goes live. */
  private syncAll(): Promise<void> {
    const run = this.syncLock.then(() => this.syncPages());
    this.syncLock = run.catch(() => undefined);
    return run;
  }

  private async syncPages(): Promise<void> {
    this.live = false;
    for (let page = 0; ; page++) {
      const msgAfter = this.cursor.seq;
      const synced = await this.withTimeout(
        new Promise<Frame>((resolve, reject) => {
          const id = `s${++this.syncCounter}`;
          this.syncWaiter = { resolve, reject, msgAfter, id };
          try {
            this.post({
              t: "sync",
              id,
              ...(this.log.seq >= 0 ? { log_after: this.log.seq } : {}),
              msg_after: msgAfter,
              limit: this.pageSize,
            });
          } catch (error) {
            this.syncWaiter = null;
            reject(error);
          }
        }),
        "sync",
      );
      if (synced.more !== true) break;
      if (this.cursor.seq <= msgAfter) {
        this.emit("error", new SessionError("history_incomplete", "the server said more messages remain but sent none in order"));
        break;
      }
      if (page > 100_000) break;
    }
    // Go live. Messages pushed while the sync ran are live messages: check them as such.
    await this.enqueue(async () => {
      const pushed = this.pushedDuringSync;
      this.pushedDuringSync = [];
      for (const { frame, headSeq } of pushed) {
        const seq = num(frame.seq);
        if (seq !== null && seq <= this.cursor.seq) continue; // the replay already covered it
        await this.onMessageFrame(frame, false, false, headSeq);
      }
      this.live = true;
      // A self-REMOVE or LEAVE that arrived between the last `synced` and now was not checked as live.
      if (this.log.seq >= 0 && !this.log.members.has(this.identity.id)) {
        throw new SessionError("removed", "this identity is not a member of the room according to the verified log");
      }
    });
    if (this.fatalError) throw this.fatalError; // e.g. removed while going live
    const future = this.deferredFuture;
    this.deferredFuture = [];
    for (const { frame, headSeq } of future) await this.enqueue(() => this.onMessageFrame(frame, false, true, headSeq));
  }

  private async onSynced(frame: Frame): Promise<void> {
    // The waiter stays registered until the checks pass, so a fatal failure here rejects it.
    const waiter = this.syncWaiter;
    if (!waiter || frame.sync !== waiter.id) return; // not the answer to this client's request; ignore
    // The log must reach what was verified before (§6.3) and what the server itself says its head is.
    if (this.pinned && this.log.seq < this.pinned.seq) {
      throw new SessionError("log_fork", `log ends at ${this.log.seq}, before the verified head ${this.pinned.seq}`);
    }
    const head = frame.log_head === null ? -1 : num(frame.log_head);
    if (head === null || head > this.log.seq) {
      throw new SessionError("log_incomplete", `the server's log head is ${String(frame.log_head)} but it sent entries to ${this.log.seq}`);
    }
    // The page's messages were handled as they arrived; the server says where the page ended.
    const through = num(frame.msg_through);
    if (through !== null && through > this.cursor.seq) {
      this.cursor = { ...this.cursor, seq: through };
      await this.store.setCursor(this.cursor);
    }
    // A REMOVE or LEAVE of this identity met while catching up counts only if
    // the verified log, as far as it now reaches, does not add it back.
    if (this.log.seq >= 0 && !this.log.members.has(this.identity.id)) {
      throw new SessionError("removed", "this identity is not a member of the room according to the verified log");
    }
    if (this.syncWaiter === waiter) this.syncWaiter = null;
    waiter.resolve(frame);
  }

  // ---------------------------------------------------------------- frames

  private async onRaw(data: unknown): Promise<void> {
    this.lastFrameAt = Date.now();
    let frame: Frame;
    try {
      const parsed: unknown = JSON.parse(String(data));
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object");
      frame = parsed as Frame;
    } catch {
      this.emit("error", new SessionError("bad_frame", "the server sent a frame that is not a JSON object"));
      return;
    }

    if (this.phase === "challenge") {
      if (frame.t !== "challenge" || typeof frame.nonce !== "string") throw new SessionError("protocol", "expected challenge");
      const nonce = fromB64u(frame.nonce);
      if (nonce.length !== 32) throw new SessionError("protocol", "challenge nonce is not 32 bytes");
      // The host comes from the URL this client dialled, never from the server (§7).
      const create = this.mode === "create";
      const sig = await signAuthResponse(this.identity, { nonce, roomId: this.roomId, host: authHost(this.url), create });
      this.phase = "auth";
      // `create` tells the server this key is willing to found the room; without it an empty room is refused, not claimed.
      this.post({ t: "auth", pub: this.identity.id, sig: b64u(sig), ...(this.mode === "create" ? { create: true } : {}) });
      return;
    }
    if (this.phase === "auth") {
      if (frame.t === "ready") {
        this.phase = "ready";
        this.handshake?.resolve(frame);
        return;
      }
      throw new SessionError("protocol", `expected ready, got ${String(frame.t)}`);
    }
    if (this.phase !== "ready") return;

    switch (frame.t) {
      case "log":
        return this.onLogFrame(frame);
      case "msg": {
        // A frame marked with this client's in-flight sync is replayed history.
        // Anything unmarked is a live push, whenever it arrives; a mark that
        // matches no request of ours earns no leniency.
        const waiter = this.syncWaiter;
        if (waiter && frame.sync === waiter.id) return this.onMessageFrame(frame, true, false, this.log.seq);
        if (this.live) return this.onMessageFrame(frame, false, false, this.log.seq);
        this.pushedDuringSync.push({ frame, headSeq: this.log.seq });
        return;
      }
      case "synced":
        return this.onSynced(frame);
      case "ack":
      case "appended":
      case "requests":
      case "dismissed":
      case "error": {
        const cid = typeof frame.cid === "string" ? frame.cid : null;
        const pending = cid ? this.pending.get(cid) : undefined;
        if (!pending) {
          if (frame.t === "error") this.emit("error", this.serverError(frame));
          return;
        }
        this.pending.delete(cid!);
        clearTimeout(pending.timer);
        try {
          pending.resolve(await pending.onReply(frame));
        } catch (error) {
          pending.reject(error);
          const failure = this.asSessionError(error);
          if (FATAL.has(failure.code)) throw failure;
        }
        return;
      }
      case "join_request": {
        const info = await this.verifyRequest(frame.request);
        if (info) this.emit("joinRequest", info);
        return;
      }
      case "request_closed":
        if (typeof frame.pub === "string") this.emit("joinRequestClosed", { id: frame.pub });
        return;
      case "pong":
      case "challenge":
      case "ready":
      default:
        return; // unknown frames are ignored (§8)
    }
  }

  /** Verifies and applies one log entry, its bundle and wraps. Any failure of the entry itself is fatal. */
  private async onLogFrame(frame: Frame): Promise<void> {
    const seq = num(frame.seq);
    if (typeof frame.entry !== "string") throw new SessionError("invalid_log", "log frame without an entry");
    if (seq !== null && seq <= this.log.seq) return; // already verified (an overlapping push and replay)
    let next: LogState;
    let bytes: Bytes;
    try {
      bytes = fromB64u(frame.entry);
      next = await applyEntry(this.log, bytes);
    } catch (error) {
      throw new SessionError("invalid_log", `log entry ${String(frame.seq)} does not verify: ${(error as Error).message}`, { cause: error });
    }
    if (seq !== next.seq) throw new SessionError("invalid_log", `frame seq ${String(frame.seq)} does not match entry seq ${next.seq}`);
    if (this.pinned && next.seq === this.pinned.seq && !equal(next.headHash, this.pinned.hash)) {
      throw new SessionError("log_fork", `entry ${next.seq} differs from the one verified earlier`);
    }

    const entry = parseEntry(bytes);
    await this.commitLog(next);

    // The subject's bundle (GENESIS and ADD only), checked against the subject named in the verified entry.
    if (frame.bundle !== undefined && frame.bundle !== null) {
      if (entry.op === Op.GENESIS || entry.op === Op.ADD) await this.learnBundle(frame.bundle, entry.subject, entry.bundleHash);
      else this.emit("error", new SessionError("bad_bundle", `log frame ${next.seq} carries a bundle it should not`));
    }

    // Wraps addressed to this identity.
    const wraps = Array.isArray(frame.wraps) ? frame.wraps : [];
    for (const wrap of wraps) await this.acceptWrap(wrap, next.seq);

    this.emitMembership(entry, next, !this.live);
    // While catching up, a REMOVE or LEAVE of this identity may be followed by
    // a later ADD that brings it back (a re-added member replays the whole
    // log), so that case is decided in `onSynced` on the final state.
    if (this.live) this.checkSelfRemoved(entry.op, entry.subject);
  }

  private async commitLog(next: LogState): Promise<void> {
    if (next.seq === 0) {
      // The room reference names the GENESIS entry; any other start is a different room under the same ID.
      if (this.expectedGenesis && !equal(next.headHash, this.expectedGenesis)) {
        throw new SessionError("log_fork", "this is not the room the reference names: its first entry differs");
      }
      this.genesis = next.headHash;
    }
    this.log = next;
    this.verifiedHashes.set(b64u(next.headHash), next.seq);
    this.snapshots[next.seq] = { members: next.members, rekeyPending: next.rekeyPending };
    if (!this.pinned || next.seq > this.pinned.seq) {
      this.pinned = { seq: next.seq, hash: next.headHash };
      await this.store.setPinnedHead(this.pinned);
    }
  }

  private emitMembership(entry: Entry, state: LogState, history: boolean): void {
    this.emit("membership", {
      seq: state.seq,
      op: OP_NAMES[entry.op] ?? "REKEY",
      signer: b64u(entry.signer),
      subject: entry.subject.every((byte) => byte === 0) ? null : b64u(entry.subject),
      role: entry.role,
      epoch: state.epoch,
      rekeyPending: state.rekeyPending,
      members: state.members,
      history,
    });
  }

  private checkSelfRemoved(op: number, subject: Uint8Array): void {
    if ((op === Op.REMOVE || op === Op.LEAVE) && equal(subject, this.identity.ed25519Pub)) {
      this.fail(new SessionError("removed", op === Op.LEAVE ? "this identity left the room" : "this identity was removed from the room"));
    }
  }

  private async learnBundle(value: unknown, subject: Bytes, committed: Bytes): Promise<void> {
    try {
      if (typeof value !== "string") throw new CryptoError("malformed", "bundle is not a string");
      // The entry that added the member commits to this exact bundle: the server cannot serve another, even an older valid one.
      if (!equal(await bundleHash(fromB64u(value)), committed)) {
        throw new CryptoError("wrong_identity", "not the bundle the log entry commits to");
      }
      const id = b64u(subject);
      const verified = await verifyKeyBundle(fromB64u(value), { expected: subject, previous: this.bundles.get(id) ?? null });
      const known = this.bundles.get(id);
      if (!known || !equal(known.bytes, verified.bytes)) {
        this.bundles.set(id, verified);
        await this.store.putBundle(verified.bytes);
      }
    } catch (error) {
      // The server cannot forge a bundle; one that fails is ignored (and wrapping for that member will fail visibly).
      this.emit("error", new SessionError("bad_bundle", `bundle for ${b64u(subject)} rejected: ${(error as Error).message}`, { cause: error }));
    }
  }

  private async acceptWrap(value: unknown, entrySeq: number): Promise<void> {
    let keyEpoch = -1;
    try {
      if (typeof value !== "string") throw new CryptoError("malformed", "wrap is not a string");
      const bytes = fromB64u(value);
      if (bytes.length !== 128) throw new CryptoError("malformed", "a wrap record is 128 bytes");
      keyEpoch = new DataView(bytes.buffer, bytes.byteOffset).getUint32(32);
      if (this.keyFor(keyEpoch)) return; // already held and verified
      const { signer, expectedCommit } = wrapContext(this.log, entrySeq, keyEpoch);
      const key = await unwrapRoomKey(bytes, {
        identity: this.identity,
        roomId: this.roomId,
        signer,
        expectedEpoch: keyEpoch,
        expectedCommit,
        keepRaw: this.keepRaw,
      });
      await this.keepKey(key);
      this.emit("key", { epoch: keyEpoch, ok: true });
    } catch (error) {
      const code = error instanceof CryptoError ? error.code : "internal";
      this.emit("key", { epoch: keyEpoch, ok: false, code, reason: (error as Error).message });
    }
  }

  /**
   * Checks and delivers one message frame (SPEC §4.4). `history` relaxes the
   * live-epoch rule; `retried` stops a future-epoch message from being
   * deferred twice.
   */
  /**
   * Decides whether the log head a message names lets its sender have sent it
   * (SPEC §4.4 step 3). The head must be an entry of this client's verified
   * log, lying in the message's epoch; at that point the sender must have been
   * a member and the room must not have been rekey-pending. A message pushed
   * live must also name a head no older than this client's own head when the
   * message arrived: an honest server only accepts a message that names its
   * current head, and delivers log entries and messages in order.
   * Returns null if acceptable.
   */
  private judgeLogHead(
    header: { logHead: Uint8Array; epoch: number; sender: Uint8Array },
    history: boolean,
    arrivalHeadSeq: number,
  ): { code: string; reason: string; unknown?: boolean } | null {
    const headSeq = this.verifiedHashes.get(b64u(header.logHead)) ?? -1;
    if (headSeq < 0) {
      return header.epoch > this.log.epoch
        ? { code: "future_epoch", reason: `message is for epoch ${header.epoch}, newer than the verified ${this.log.epoch}`, unknown: true }
        : { code: "unknown_log_head", reason: "message names a log head this client has not verified", unknown: true };
    }
    if (epochAtSeq(this.log, headSeq) !== header.epoch) {
      return { code: "wrong_log_head", reason: "message names a log head outside its own epoch" };
    }
    if (!history && headSeq < arrivalHeadSeq) {
      return header.epoch < epochAtSeq(this.log, arrivalHeadSeq)
        ? { code: "stale_epoch", reason: `pushed message is for epoch ${header.epoch}, older than the current one` }
        : { code: "stale_log_head", reason: "pushed message names a log head older than this client's" };
    }
    const then = this.snapshots[headSeq];
    if (!then) return { code: "wrong_log_head", reason: "no record of the log at that head" };
    if (then.rekeyPending) return { code: "rekey_pending", reason: "message sent while the room was rekey-pending" };
    if (!then.members.has(b64u(header.sender))) {
      return { code: "not_current_member", reason: "sender was not a member at the log head it named" };
    }
    return null;
  }

  private async onMessageFrame(frame: Frame, history: boolean, retried: boolean, arrivalHeadSeq: number): Promise<void> {
    const seq = num(frame.seq);
    const reject = (code: string, reason: string, claimedSender?: string, claimedEpoch?: number): void =>
      this.emit("rejected", { seq, code, reason, claimedSender, claimedEpoch });
    if (seq !== null && seq > this.cursor.seq) this.cursor = { ...this.cursor, seq };

    let bytes: Bytes;
    let header: ReturnType<typeof peekEnvelope>;
    try {
      if (typeof frame.env !== "string") throw new CryptoError("malformed", "msg frame without env");
      bytes = fromB64u(frame.env);
      header = peekEnvelope(bytes);
    } catch (error) {
      reject("malformed", (error as Error).message);
      await this.store.setCursor(this.cursor);
      return;
    }
    const claimedSender = b64u(header.sender);
    const epoch = header.epoch;

    // §4.4 step 3: the log head the sender named decides whether it may have sent this.
    const verdict = this.judgeLogHead(header, history, arrivalHeadSeq);
    if (verdict) {
      if (verdict.unknown && !history && !retried) {
        // The sender is ahead of this client, or on another log. Resync, then judge once more.
        this.deferredFuture.push({ frame, headSeq: arrivalHeadSeq });
        void this.syncAll().catch(() => undefined);
        reject(verdict.code, `${verdict.reason}; resyncing`, claimedSender, epoch);
        return;
      }
      if (verdict.unknown && !history) {
        // Still unknown after a resync: the server is withholding log entries, or the sender is on a fork.
        this.emit("error", new SessionError("log_suspect", `a message from ${claimedSender} names a log head this client cannot obtain`));
      }
      reject(verdict.code, verdict.reason, claimedSender, epoch);
      await this.store.setCursor(this.cursor);
      return;
    }

    const roomKey = this.keyFor(epoch);
    if (!roomKey) {
      if (epochInfo(this.log, epoch)) this.unreadable.add(b64u(await messageId(bytes)));
      reject("no_key", `no verified room key for epoch ${epoch}`, claimedSender, epoch);
      await this.store.setCursor(this.cursor);
      return;
    }
    let opened;
    try {
      opened = await openMessage(bytes, {
        roomId: this.roomId,
        epoch,
        roomKey,
        allowedSenders: membersAtEpochStart(this.log, epoch),
        // Judged again here, now on the authenticated header.
        isLogHeadAcceptable: (head) => this.judgeLogHead({ ...header, logHead: head }, history, arrivalHeadSeq) === null,
        isSeen: async (id) => Boolean(await this.store.hasSeen(b64u(id))),
      });
    } catch (error) {
      reject(error instanceof CryptoError ? error.code : "internal", (error as Error).message, claimedSender, epoch);
      await this.store.setCursor(this.cursor);
      return;
    }
    const id = b64u(opened.msgId);
    await this.store.markSeen(id);
    this.cursor = { seq: this.cursor.seq, lastMsgId: id };
    await this.store.setCursor(this.cursor);

    const parentZero = opened.parent.every((byte) => byte === 0);
    const parent = parentZero ? null : b64u(opened.parent);
    const parentMissing = parent !== null && !this.unreadable.has(parent) && !(await this.store.hasSeen(parent));
    const supported = opened.kind === Kind.TEXT || opened.kind === Kind.JSON;
    this.emit("message", {
      id,
      seq: seq ?? 0,
      serverTime: num(frame.at) ?? 0,
      sentAt: opened.sentAt,
      epoch,
      sender: b64u(opened.sender),
      own: equal(opened.sender, this.identity.ed25519Pub),
      kind: opened.kind,
      supported,
      text: supported ? new TextDecoder().decode(opened.body) : null,
      body: opened.body,
      parent,
      parentMissing,
      history,
    });
  }

  // ------------------------------------------------------------ own writes

  private async onOwnAck(
    frame: Frame,
    sealed: { msgId: Bytes; epoch: number; parent: string | null },
    kind: number,
    body: Uint8Array,
  ): Promise<ChatMessage> {
    const id = b64u(sealed.msgId);
    await this.store.markSeen(id);
    const seq = num(frame.seq) ?? 0;
    this.cursor = { seq: Math.max(this.cursor.seq, seq), lastMsgId: id };
    await this.store.setCursor(this.cursor);
    return this.ownMessage(sealed.msgId, seq, num(frame.at) ?? Date.now(), sealed.epoch, kind, body, sealed.parent);
  }

  private ownMessage(
    msgId: Bytes,
    seq: number,
    at: number,
    epoch: number,
    kind: number,
    body: Uint8Array,
    parent: string | null,
    emit = true,
  ): ChatMessage {
    const supported = kind === Kind.TEXT || kind === Kind.JSON;
    const message: ChatMessage = {
      id: b64u(msgId),
      seq,
      serverTime: at,
      sentAt: at,
      epoch,
      sender: this.identity.id,
      own: true,
      kind,
      supported,
      text: supported ? new TextDecoder().decode(body) : null,
      body: body.slice(),
      parent,
      parentMissing: false,
      history: false,
    };
    if (emit) this.emit("message", message);
    return message;
  }

  /**
   * Builds one entry on the current verified state, uploads it, and on
   * `appended` adopts the state the entry leads to. Not retried here.
   */
  private async appendOnce(request: EntryRequest, onUpload?: (sent: AppendResult) => void): Promise<AppendResult> {
    const base = this.log;
    const role = roleOfMe(base, this.identity.id);
    if ((request.op === Op.ADD || request.op === Op.REMOVE || request.op === Op.SET_ROLE) && role !== Role.ADMIN) {
      throw new SessionError("not_admin", "only an admin can do this");
    }
    const extra = new Map<string, VerifiedKeyBundle>();
    for (const bundle of request.bundles ?? []) extra.set(b64u(bundle.ed25519Pub), bundle);
    if (request.op === Op.GENESIS) extra.set(this.identity.id, await this.ownBundle());

    let history = request.history ?? [];
    if (request.op === Op.ADD && request.shareHistory) {
      const wanted = Array.isArray(request.shareHistory)
        ? request.shareHistory
        : Array.from({ length: base.epoch }, (_, i) => i + 1);
      history = [];
      for (const epoch of wanted) {
        const key = this.keyFor(epoch);
        if (key?.raw) history.push(key);
        else if (Array.isArray(request.shareHistory)) {
          throw new SessionError("no_key", `cannot share epoch ${epoch}: no verified key with raw bytes`);
        }
      }
    }

    let prepared: PreparedEntry;
    try {
      prepared = await prepareEntry(base, this.identity, {
        op: request.op,
        subject: request.subject,
        role: request.role,
        history,
        bundleFor: (pub) => extra.get(b64u(pub)) ?? this.bundles.get(b64u(pub)),
      });
    } catch (error) {
      if (error instanceof TypeError && /bundle/.test(error.message)) {
        throw new SessionError("no_bundle", error.message, { cause: error });
      }
      throw this.asSessionError(error);
    }

    const hash = b64u(await entryHash(prepared.entry));
    const frame: Frame = { t: "append", entry: b64u(prepared.entry), wraps: prepared.wraps.map(b64u) };
    if (prepared.bundle) frame.bundle = b64u(prepared.bundle);
    onUpload?.({ seq: prepared.state.seq, epoch: prepared.state.epoch, hash });
    return (await this.request(frame, async (reply) => {
      if (reply.t !== "appended") throw this.serverError(reply);
      // The server says our entry is now at the head. It must be the entry we
      // built on the state we built it on; anything else means the server and
      // this client disagree about the log.
      if (this.log !== base || reply.hash !== hash || num(reply.seq) !== prepared.state.seq) {
        throw new SessionError("log_fork", "the server accepted our entry on a log this client has not verified");
      }
      const entry = parseEntry(prepared.entry);
      await this.commitLog(prepared.state);
      if (prepared.roomKey) {
        await this.keepKey(prepared.roomKey);
        this.emit("key", { epoch: prepared.roomKey.epoch, ok: true });
      }
      if (prepared.bundle) {
        const subject = b64u(entry.subject);
        const verified = extra.get(subject);
        if (verified && !equal(this.bundles.get(subject)?.bytes ?? new Uint8Array(0), verified.bytes)) {
          this.bundles.set(subject, verified);
          await this.store.putBundle(verified.bytes);
        }
      }
      this.emitMembership(entry, prepared.state, false);
      this.checkSelfRemoved(entry.op, entry.subject);
      return { seq: prepared.state.seq, epoch: prepared.state.epoch, hash } satisfies AppendResult;
    })) as AppendResult;
  }
}

function roleOfMe(state: LogState, id: string): number {
  return state.members.get(id) ?? Role.NONE;
}

export type { SessionErrorCode };
