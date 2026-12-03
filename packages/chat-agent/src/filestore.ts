/**
 * A `RoomStore` (chat-client) backed by one JSON file per room:
 * `<dir>/rooms/<room id>.json`, mode 0600, replaced atomically on every change.
 *
 * Room keys are stored encrypted (AES-256-GCM under the agent's state key,
 * derived from its identity key; associated data binds room and epoch), so
 * the state directory alone does not reveal message content, and a
 * passphrase-protected key file keeps protecting it. Everything else (pinned
 * head, cursor, seen message IDs, public key bundles) is not secret.
 *
 * The session re-verifies everything it loads from here against the log, so
 * a corrupted or tampered state file can make the client refuse the room
 * (a changed pinned head looks like a fork) but cannot make it accept a
 * wrong key or member.
 */
import { open, readFile, stat, unlink } from "node:fs/promises";
import { join } from "node:path";
import type { MessageCursor, PinnedHead, RoomStore } from "chat-client";
import { b64u, concat, fromB64u, importRoomKey, type RoomKey } from "chat-crypto";
import { writePrivateFile } from "./keyfile.js";

interface StateJson {
  version: 1;
  room_id: string;
  pinned: { seq: number; hash: string } | null;
  cursor: MessageCursor | null;
  /** epoch -> sealed raw key and its commitment */
  keys: Record<string, { commit: string; nonce: string; sealed: string }>;
  bundles: Record<string, string>;
  seen: string[];
}

/** `created_at` of a stored bundle (bytes 66..74, SPEC §3); -1 if it does not parse. */
function createdAt(bundleText: string): number {
  try {
    const bytes = fromB64u(bundleText);
    return bytes.length === 138 ? Number(new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(66)) : -1;
  } catch {
    return -1;
  }
}

/**
 * A message from another member, decrypted and verified, waiting to be
 * handed to the agent (`wait` and `listen` print from here). Plain data so it
 * can be stored as JSON.
 */
export interface InboxMessage {
  id: string;
  seq: number;
  serverTime: number;
  sentAt: number;
  sender: string;
  senderFingerprint: string;
  kind: number;
  supported: boolean;
  text: string | null;
  parentMissing: boolean;
}

interface InboxJson {
  pending: InboxMessage[];
  /** IDs already handed over, newest last, so a message is never handed over twice. */
  delivered: string[];
}

/** How many delivered IDs the inbox remembers. */
const MAX_DELIVERED = 5_000;

/** Replay-guard IDs kept per room. Older ones are dropped; see SPEC §11 on replays. */
const MAX_SEEN = 50_000;
const LOCK_WAIT_MS = 5_000;
const STALE_LOCK_MS = 10_000;

export class FileStore implements RoomStore {
  readonly path: string;
  private state: StateJson | null = null;
  private seen = new Set<string>();
  private writing: Promise<void> = Promise.resolve();
  readonly inboxPath: string;
  private inboxQueue: Promise<unknown> = Promise.resolve();

  /**
   * @param dir the state directory (created 0700 if missing)
   * @param roomId the room, as canonical b64u
   * @param stateKey AES-GCM key that seals room keys (`LoadedIdentity.stateKey`)
   */
  constructor(
    dir: string,
    readonly roomId: string,
    private readonly stateKey: CryptoKey,
  ) {
    if (!/^[A-Za-z0-9_-]{22}$/.test(roomId)) throw new TypeError("roomId must be 22 base64url characters");
    this.path = join(dir, "rooms", `${roomId}.json`);
    this.inboxPath = join(dir, "rooms", `${roomId}.inbox`);
  }

  private async load(): Promise<StateJson> {
    if (this.state) return this.state;
    let state: StateJson;
    try {
      state = JSON.parse(await readFile(this.path, "utf8")) as StateJson;
      if (state.version !== 1 || state.room_id !== this.roomId) throw new Error(`${this.path} is not state for room ${this.roomId}`);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      state = { version: 1, room_id: this.roomId, pinned: null, cursor: null, keys: {}, bundles: {}, seen: [] };
    }
    this.state = state;
    this.seen = new Set(state.seen);
    return state;
  }

  /**
   * Persists the current state. Writes are serialized; each replaces the file
   * atomically. Before writing, whatever another process (or another
   * `FileStore` on the same file) wrote since this one loaded is merged in,
   * so that a concurrent `listen` and `send` on one room cannot erase each
   * other's room keys. Losing an old epoch key is permanent once the server
   * has deleted the wraps (e.g. after this identity was removed).
   * A failed write does not stop later writes.
   */
  private save(): Promise<void> {
    const run = async (): Promise<void> => {
      const state = this.state!;
      const unlock = await this.lock();
      try {
        await this.mergeFromDisk(state);
        // Keep the newest IDs only: the list is rewritten on every change.
        if (this.seen.size > MAX_SEEN) this.seen = new Set([...this.seen].slice(-MAX_SEEN));
        state.seen = [...this.seen];
        await writePrivateFile(this.path, `${JSON.stringify(state)}\n`);
      } finally {
        await unlock();
      }
    };
    const next = this.writing.catch(() => undefined).then(run);
    this.writing = next;
    return next;
  }

  /**
   * Takes the room file's lock, so that the read-merge-write above is not
   * interleaved with another process doing the same. The lock is a file
   * created exclusively; one left behind by a crashed process is taken over
   * after `STALE_LOCK_MS`. If the lock cannot be had in time the write goes
   * ahead anyway: the merge still protects against most losses.
   */
  private async lock(lockPath = `${this.path}.lock`): Promise<() => Promise<void>> {
    const deadline = Date.now() + LOCK_WAIT_MS;
    for (;;) {
      try {
        await (await open(lockPath, "wx", 0o600)).close();
        return async () => {
          await unlink(lockPath).catch(() => undefined);
        };
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENOENT") return async () => undefined; // no state directory yet; the write creates it
        if (code !== "EEXIST") throw error;
        const age = await stat(lockPath).then((s) => Date.now() - s.mtimeMs, () => 0);
        if (age > STALE_LOCK_MS) await unlink(lockPath).catch(() => undefined);
        else if (Date.now() > deadline) return async () => undefined;
        else await new Promise((resolve) => setTimeout(resolve, 15 + Math.random() * 25));
      }
    }
  }

  // ------------------------------------------------------------------ inbox
  //
  // Messages from others are put here by every command that connects, and
  // taken out only by the commands that show them to the agent. The session's
  // replay guard means a message is processed once, by whichever command
  // happens to be connected when it arrives; without the inbox, a message
  // processed by `send` or `members` was never shown to anyone.
  //
  // The file holds decrypted text, so it is encrypted under the state key,
  // like the room keys. Each change is a locked read-modify-write of the file,
  // so concurrent commands neither lose nor duplicate messages.

  /** Adds messages to the inbox, skipping any already pending or already handed over. */
  appendInbox(messages: InboxMessage[]): Promise<void> {
    return this.withInbox((inbox) => {
      const known = new Set([...inbox.delivered, ...inbox.pending.map((m) => m.id)]);
      for (const message of messages) if (!known.has(message.id)) inbox.pending.push(message);
      return undefined;
    });
  }

  /** Takes every pending message, oldest first, and records them as handed over. */
  takeInbox(): Promise<InboxMessage[]> {
    return this.withInbox((inbox) => {
      const taken = inbox.pending.sort((a, b) => a.seq - b.seq || a.serverTime - b.serverTime);
      inbox.pending = [];
      inbox.delivered = [...inbox.delivered, ...taken.map((m) => m.id)].slice(-MAX_DELIVERED);
      return taken;
    });
  }

  private withInbox<T>(change: (inbox: InboxJson) => T): Promise<T> {
    const run = async (): Promise<T> => {
      const unlock = await this.lock(`${this.inboxPath}.lock`);
      try {
        const inbox = await this.readInbox();
        const result = change(inbox);
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const sealed = new Uint8Array(
          await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: nonce, additionalData: this.inboxAad() },
            this.stateKey,
            new TextEncoder().encode(JSON.stringify(inbox)),
          ),
        );
        await writePrivateFile(this.inboxPath, `${JSON.stringify({ nonce: b64u(nonce), sealed: b64u(sealed) })}\n`);
        return result;
      } finally {
        await unlock();
      }
    };
    // Serialize within this process too, so one process never waits on its own lock.
    const next = this.inboxQueue.catch(() => undefined).then(run);
    this.inboxQueue = next;
    return next;
  }

  private async readInbox(): Promise<InboxJson> {
    let text: string;
    try {
      text = await readFile(this.inboxPath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return { pending: [], delivered: [] };
      throw error;
    }
    const stored = JSON.parse(text) as { nonce: string; sealed: string };
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64u(stored.nonce), additionalData: this.inboxAad() },
      this.stateKey,
      fromB64u(stored.sealed),
    );
    const inbox = JSON.parse(new TextDecoder().decode(plain)) as InboxJson;
    return { pending: inbox.pending ?? [], delivered: inbox.delivered ?? [] };
  }

  private inboxAad(): Uint8Array<ArrayBuffer> {
    return concat(new TextEncoder().encode("claudelaborate-agent/v1/inbox"), fromB64u(this.roomId));
  }

  /** Merges state written to the file by others: keys and bundles it lacks, seen IDs, and a further pinned head or cursor. */
  private async mergeFromDisk(state: StateJson): Promise<void> {
    let disk: StateJson;
    try {
      disk = JSON.parse(await readFile(this.path, "utf8")) as StateJson;
    } catch {
      return; // no file yet, or unreadable: nothing to merge
    }
    if (!disk || disk.version !== 1 || disk.room_id !== this.roomId) return;
    for (const [epoch, sealed] of Object.entries(disk.keys ?? {})) {
      if (!(epoch in state.keys)) state.keys[epoch] = sealed;
    }
    for (const [id, bundle] of Object.entries(disk.bundles ?? {})) {
      const ours = state.bundles[id];
      if (ours === undefined || createdAt(bundle) > createdAt(ours)) state.bundles[id] = bundle;
    }
    for (const id of disk.seen ?? []) this.seen.add(id);
    if (disk.pinned && (!state.pinned || disk.pinned.seq > state.pinned.seq)) state.pinned = disk.pinned;
    if (disk.cursor && (!state.cursor || disk.cursor.seq > state.cursor.seq)) state.cursor = disk.cursor;
  }

  private aad(epoch: number): Uint8Array<ArrayBuffer> {
    const e = new Uint8Array(4);
    new DataView(e.buffer).setUint32(0, epoch);
    return concat(new TextEncoder().encode("claudelaborate-agent/v1/room-key"), fromB64u(this.roomId), e);
  }

  async getPinnedHead(): Promise<PinnedHead | null> {
    const { pinned } = await this.load();
    return pinned && { seq: pinned.seq, hash: fromB64u(pinned.hash) };
  }

  async setPinnedHead(head: PinnedHead): Promise<void> {
    (await this.load()).pinned = { seq: head.seq, hash: b64u(head.hash) };
    await this.save();
  }

  async getRoomKeys(): Promise<RoomKey[]> {
    const { keys } = await this.load();
    const out: RoomKey[] = [];
    for (const [epochText, stored] of Object.entries(keys)) {
      const epoch = Number(epochText);
      try {
        const raw = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: fromB64u(stored.nonce), additionalData: this.aad(epoch) },
            this.stateKey,
            fromB64u(stored.sealed),
          ),
        );
        out.push(await importRoomKey({ roomId: fromB64u(this.roomId), epoch, raw, expectedCommit: fromB64u(stored.commit), keepRaw: true }));
        raw.fill(0);
      } catch {
        // A key that does not decrypt or match its commitment is dropped; the session can unwrap it again.
      }
    }
    return out;
  }

  async putRoomKey(key: RoomKey): Promise<void> {
    if (!key.raw) throw new TypeError("FileStore needs room keys with raw bytes (run the session with keepRawKeys: true)");
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const sealed = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: this.aad(key.epoch) }, this.stateKey, key.raw),
    );
    (await this.load()).keys[String(key.epoch)] = { commit: b64u(key.commit), nonce: b64u(nonce), sealed: b64u(sealed) };
    await this.save();
  }

  async getBundles(): Promise<Uint8Array[]> {
    return Object.values((await this.load()).bundles).map(fromB64u);
  }

  async putBundle(bundle: Uint8Array): Promise<void> {
    (await this.load()).bundles[b64u(bundle.subarray(2, 34))] = b64u(bundle);
    await this.save();
  }

  async hasSeen(msgId: string): Promise<boolean> {
    await this.load();
    return this.seen.has(msgId);
  }

  async markSeen(msgId: string): Promise<void> {
    await this.load();
    this.seen.add(msgId);
    await this.save();
  }

  async getCursor(): Promise<MessageCursor | null> {
    const { cursor } = await this.load();
    return cursor && { ...cursor };
  }

  async setCursor(cursor: MessageCursor): Promise<void> {
    (await this.load()).cursor = { ...cursor };
    await this.save();
  }
}
