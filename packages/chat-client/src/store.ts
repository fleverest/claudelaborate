/**
 * Persistence for one room's client state.
 *
 * A `RoomStore` holds what a client must remember about one room between
 * sessions. Nothing in it is trusted on load: the session re-verifies the log
 * from seq 0 against the pinned head, re-verifies bundles, and only uses a
 * stored room key whose `commit` matches the verified log's `key_commit` for
 * that epoch.
 *
 * Shapes are chosen so that both kinds of backend are easy:
 *
 * - A browser can put `RoomKey` objects straight into IndexedDB: a `RoomKey`
 *   is plain data plus a non-extractable `CryptoKey`, which survives
 *   structured clone. Such a store can run with `keepRawKeys: false`, so room
 *   key bytes never enter JavaScript memory (at the cost of not being able to
 *   share history keys on ADD).
 * - A Node store cannot persist a `CryptoKey`, so it writes `raw`, `epoch` and
 *   `commit` and re-imports with `importRoomKey` on load. It needs the session
 *   to run with `keepRawKeys: true` (the default) and should throw from
 *   `putRoomKey` if `raw` is null.
 *
 * Every method may be synchronous or asynchronous. The session calls them one
 * at a time (never concurrently for the same store), in the order the events
 * happened.
 */
import type { RoomKey } from "chat-crypto";

/** The highest log entry this client has verified (SPEC §6.3). */
export interface PinnedHead {
  seq: number;
  /** SHA-256 of that entry, 32 bytes. */
  hash: Uint8Array;
}

/** Where message history reading got to. */
export interface MessageCursor {
  /** Highest server message `seq` processed (accepted or rejected). */
  seq: number;
  /** `b64u(msg_id)` of the newest accepted message, used as `parent` when sending; null if none. */
  lastMsgId: string | null;
}

type MaybePromise<T> = T | Promise<T>;

export interface RoomStore {
  getPinnedHead(): MaybePromise<PinnedHead | null>;
  setPinnedHead(head: PinnedHead): MaybePromise<void>;

  /** Every room key held, any epoch. Keys are checked against the verified log before use. */
  getRoomKeys(): MaybePromise<RoomKey[]>;
  /** Stores (or replaces) the key for `key.epoch`. */
  putRoomKey(key: RoomKey): MaybePromise<void>;

  /** Verified 138-byte key bundles, newest per identity. Re-verified on load. */
  getBundles(): MaybePromise<Uint8Array[]>;
  /** Stores a verified bundle, replacing any older one for the same identity. */
  putBundle(bundle: Uint8Array): MaybePromise<void>;

  /** Replay guard (SPEC §4.4 step 5): has this `b64u(msg_id)` been accepted before? */
  hasSeen(msgId: string): MaybePromise<boolean>;
  markSeen(msgId: string): MaybePromise<void>;

  getCursor(): MaybePromise<MessageCursor | null>;
  setCursor(cursor: MessageCursor): MaybePromise<void>;
}

/** A `RoomStore` that keeps everything in memory. State is lost when the object is dropped. */
export class MemoryStore implements RoomStore {
  private head: PinnedHead | null = null;
  private readonly keys = new Map<number, RoomKey>();
  private readonly bundles = new Map<string, Uint8Array>();
  private readonly seen = new Set<string>();
  private cursor: MessageCursor | null = null;

  getPinnedHead(): PinnedHead | null {
    return this.head && { seq: this.head.seq, hash: this.head.hash.slice() };
  }
  setPinnedHead(head: PinnedHead): void {
    this.head = { seq: head.seq, hash: head.hash.slice() };
  }
  getRoomKeys(): RoomKey[] {
    return [...this.keys.values()];
  }
  putRoomKey(key: RoomKey): void {
    this.keys.set(key.epoch, key);
  }
  getBundles(): Uint8Array[] {
    return [...this.bundles.values()].map((bundle) => bundle.slice());
  }
  putBundle(bundle: Uint8Array): void {
    // Bytes 2..34 are the Ed25519 key (SPEC §3).
    this.bundles.set(String.fromCharCode(...bundle.subarray(2, 34)), bundle.slice());
  }
  hasSeen(msgId: string): boolean {
    return this.seen.has(msgId);
  }
  markSeen(msgId: string): void {
    this.seen.add(msgId);
  }
  getCursor(): MessageCursor | null {
    return this.cursor && { ...this.cursor };
  }
  setCursor(cursor: MessageCursor): void {
    this.cursor = { ...cursor };
  }
}
