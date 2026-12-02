/**
 * `RoomStore` (chat-client) on IndexedDB, for one room.
 *
 * Room keys are stored as `RoomKey` objects whose `key` is a non-extractable
 * `CryptoKey`; IndexedDB keeps it by structured clone. The session runs with
 * `keepRawKeys: false`, and `putRoomKey` strips `raw` regardless, so room key
 * bytes are never written to storage.
 */
import type { MessageCursor, PinnedHead, RoomStore } from "chat-client";
import { b64u, type RoomKey, withoutRaw } from "chat-crypto";
import { type Db, roomRange } from "./db.js";

interface HeadRow {
  room: string;
  seq: number;
  hash: Uint8Array;
}
interface CursorRow extends MessageCursor {
  room: string;
}
interface KeyRow {
  room: string;
  epoch: number;
  key: RoomKey;
}
interface BundleRow {
  room: string;
  id: string;
  bytes: Uint8Array;
}

export class IdbRoomStore implements RoomStore {
  constructor(
    private readonly db: Db,
    readonly room: string,
  ) {}

  async getPinnedHead(): Promise<PinnedHead | null> {
    const row = await this.db.get<HeadRow>("heads", this.room);
    return row ? { seq: row.seq, hash: new Uint8Array(row.hash) } : null;
  }
  async setPinnedHead(head: PinnedHead): Promise<void> {
    await this.db.put("heads", { room: this.room, seq: head.seq, hash: new Uint8Array(head.hash) } satisfies HeadRow);
  }

  async getRoomKeys(): Promise<RoomKey[]> {
    return (await this.db.getAll<KeyRow>("roomKeys", roomRange(this.room))).map((row) => row.key);
  }
  async putRoomKey(key: RoomKey): Promise<void> {
    // Never persist raw room key bytes, even if a caller kept them.
    const stored = key.raw ? withoutRaw(key) : key;
    await this.db.put("roomKeys", { room: this.room, epoch: stored.epoch, key: stored } satisfies KeyRow);
  }

  async getBundles(): Promise<Uint8Array[]> {
    return (await this.db.getAll<BundleRow>("bundles", roomRange(this.room))).map((row) => new Uint8Array(row.bytes));
  }
  async putBundle(bundle: Uint8Array): Promise<void> {
    // Bytes 2..34 of a bundle are its Ed25519 key (SPEC §3); one row per identity.
    const id = b64u(bundle.slice(2, 34));
    await this.db.put("bundles", { room: this.room, id, bytes: new Uint8Array(bundle) } satisfies BundleRow);
  }

  async hasSeen(msgId: string): Promise<boolean> {
    return (await this.db.count("seen", [this.room, msgId])) > 0;
  }
  async markSeen(msgId: string): Promise<void> {
    await this.db.put("seen", { room: this.room, id: msgId });
  }

  async getCursor(): Promise<MessageCursor | null> {
    const row = await this.db.get<CursorRow>("cursors", this.room);
    return row ? { seq: row.seq, lastMsgId: row.lastMsgId } : null;
  }
  async setCursor(cursor: MessageCursor): Promise<void> {
    await this.db.put("cursors", { room: this.room, seq: cursor.seq, lastMsgId: cursor.lastMsgId } satisfies CursorRow);
  }
}
