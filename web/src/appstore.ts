/**
 * App-level persistence on top of `Db`: the identity, local nicknames, the
 * list of rooms, and each room's displayed history (timeline).
 */
import type { Identity } from "chat-crypto";
import { type Db, ROOM_STORES, roomRange, STORES } from "./db.js";
import { IdbRoomStore } from "./roomstore.js";
import type { TimelineItem } from "./timeline.js";

/**
 * The identity as stored. `identity` holds only non-extractable CryptoKeys and
 * public bytes. `backup` is the passphrase-encrypted backup blob (SPEC §13),
 * made when the private key bytes last existed (creation or import), or null
 * if the user chose not to set a passphrase.
 */
export interface StoredIdentity {
  identity: Identity;
  /** This identity's signed key bundle (SPEC §3), 138 bytes. */
  bundle: Uint8Array;
  backup: Uint8Array | null;
  createdAt: number;
  /** How the identity got here. */
  origin: "generated" | "imported";
}

export interface Nickname {
  /** Identity string, b64u(ed25519_pub). */
  id: string;
  name: string;
  updatedAt: number;
}

export interface RoomRecord {
  room: string;
  /** Local label, never sent anywhere. */
  label: string;
  addedAt: number;
  /**
   * "creating": the user asked to create it and GENESIS has not been confirmed
   * yet (only then is `create: true` sent, SPEC §7); "pending": opened from a
   * link, waiting to be added; "member": joined; "removed": verified removal
   * or leave.
   */
  status: "creating" | "pending" | "member" | "removed";
  lastOpenedAt: number;
  /** `b64u` hash of the room's GENESIS entry: from the link that brought the user here, or learned on creating the room. */
  genesis?: string | null;
  /** True if the user first joined without a genesis hash, so nothing tied the room they were shown to the link they followed. */
  joinedUnpinned?: boolean;
}

export const MAX_NICKNAME = 64;
export const MAX_LABEL = 64;

/** Trims, collapses whitespace and removes control and bidi-override characters from a local name. */
export function cleanName(name: string, max: number): string {
  return name
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

/** Choices that apply to this device only. */
export interface Preferences {
  /**
   * Keep decrypted messages in this browser's storage so they are still there
   * after a reload. When off, they live in memory only: closing the tab loses
   * them, and they cannot be fetched again (the server holds only ciphertext
   * this device will not accept twice).
   */
  keepHistory: boolean;
}

const DEFAULT_PREFERENCES: Preferences = { keepHistory: true };

export class AppStore {
  private preferences: Preferences | null = null;

  constructor(readonly db: Db) {}

  // -------------------------------------------------------------- preferences

  async getPreferences(): Promise<Preferences> {
    this.preferences ??= { ...DEFAULT_PREFERENCES, ...((await this.db.get<Partial<Preferences>>("identity", "preferences")) ?? {}) };
    return this.preferences;
  }

  /** Saves the preferences. Turning history off also deletes the decrypted history already stored. */
  async setPreferences(next: Preferences): Promise<void> {
    await this.db.write(["identity", "timeline"], (tx) => {
      tx.objectStore("identity").put(next, "preferences");
      if (!next.keepHistory) tx.objectStore("timeline").clear();
    });
    this.preferences = { ...next };
  }

  // ---------------------------------------------------------------- identity

  getIdentity(): Promise<StoredIdentity | undefined> {
    return this.db.get<StoredIdentity>("identity", "self");
  }

  /**
   * Stores the identity. Replacing an identity with a different key makes
   * every room's state meaningless (room keys were unwrapped for the old key),
   * so that state and the room list are cleared in the same transaction.
   */
  async setIdentity(stored: StoredIdentity): Promise<void> {
    if (stored.backup !== null && !(stored.backup instanceof Uint8Array)) throw new TypeError("backup must be bytes");
    const previous = await this.getIdentity();
    const replacing = previous !== undefined && previous.identity.id !== stored.identity.id;
    await this.db.write(["identity", "rooms", ...ROOM_STORES], (tx) => {
      if (replacing) {
        tx.objectStore("rooms").clear();
        for (const store of ROOM_STORES) tx.objectStore(store).clear();
      }
      tx.objectStore("identity").put(stored, "self");
    });
  }

  async setBackup(backup: Uint8Array): Promise<void> {
    const stored = await this.getIdentity();
    if (!stored) throw new Error("no identity");
    await this.db.put("identity", { ...stored, backup }, "self");
  }

  // --------------------------------------------------------------- nicknames

  async getNicknames(): Promise<Map<string, string>> {
    const rows = await this.db.getAll<Nickname>("nicknames");
    return new Map(rows.map((row) => [row.id, row.name]));
  }

  /** Sets a nickname; an empty name removes it. */
  async setNickname(id: string, name: string): Promise<void> {
    const clean = cleanName(name, MAX_NICKNAME);
    if (clean === "") await this.db.delete("nicknames", id);
    else await this.db.put("nicknames", { id, name: clean, updatedAt: Date.now() } satisfies Nickname);
  }

  // ------------------------------------------------------------------- rooms

  async getRooms(): Promise<RoomRecord[]> {
    const rooms = await this.db.getAll<RoomRecord>("rooms");
    return rooms.sort((a, b) => b.lastOpenedAt - a.lastOpenedAt);
  }

  getRoom(room: string): Promise<RoomRecord | undefined> {
    return this.db.get<RoomRecord>("rooms", room);
  }

  async putRoom(record: RoomRecord): Promise<void> {
    await this.db.put("rooms", { ...record, label: cleanName(record.label, MAX_LABEL) });
  }

  async updateRoom(room: string, change: Partial<Omit<RoomRecord, "room">>): Promise<RoomRecord | undefined> {
    const record = await this.getRoom(room);
    if (!record) return undefined;
    const next = { ...record, ...change };
    await this.putRoom(next);
    return next;
  }

  /** Forgets a room on this device: its record, keys, verified head and history. */
  async forgetRoom(room: string): Promise<void> {
    await this.db.write(["rooms", ...ROOM_STORES], (tx) => {
      tx.objectStore("rooms").delete(room);
      for (const store of ROOM_STORES) {
        // heads and cursors are keyed by the bare room ID, the rest by [room, ...].
        tx.objectStore(store).delete(store === "heads" || store === "cursors" ? room : roomRange(room));
      }
    });
  }

  roomStore(room: string): IdbRoomStore {
    return new IdbRoomStore(this.db, room);
  }

  // ---------------------------------------------------------------- timeline

  async getTimeline(room: string): Promise<TimelineItem[]> {
    return this.db.getAll<TimelineItem>("timeline", roomRange(room));
  }

  async putTimelineItem(item: TimelineItem): Promise<void> {
    if (!(await this.getPreferences()).keepHistory) return; // memory only
    await this.db.put("timeline", item);
  }

  async deleteTimelineItem(room: string, key: string): Promise<void> {
    await this.db.delete("timeline", [room, key]);
  }

  // ------------------------------------------------------------------ wipe

  /** Deletes everything this app stored on this device. */
  async wipe(): Promise<void> {
    await this.db.write([...STORES], (tx) => {
      for (const store of STORES) tx.objectStore(store).clear();
    });
  }
}
