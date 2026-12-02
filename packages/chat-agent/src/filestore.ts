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
import { readFile } from "node:fs/promises";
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

export class FileStore implements RoomStore {
  readonly path: string;
  private state: StateJson | null = null;
  private seen = new Set<string>();
  private writing: Promise<void> = Promise.resolve();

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

  /** Persists the current state. Writes are serialized; each replaces the file atomically. */
  private save(): Promise<void> {
    const state = this.state!;
    state.seen = [...this.seen];
    const text = `${JSON.stringify(state)}\n`;
    this.writing = this.writing.then(() => writePrivateFile(this.path, text));
    return this.writing;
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
