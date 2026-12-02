/**
 * The app's IndexedDB database and a small promise wrapper around it.
 *
 * Schema (version 1). Every room-scoped store is keyed by `[room, ...]`, where
 * `room` is the room ID as canonical b64u, so one room's rows form a
 * contiguous key range.
 *
 *   identity   out-of-line key "self"  StoredIdentity (non-extractable CryptoKeys,
 *                                       public bytes, own bundle, encrypted backup)
 *   nicknames  keyPath "id"            { id, name, updatedAt }
 *   rooms      keyPath "room"          RoomRecord
 *   heads      keyPath "room"          { room, seq, hash }        RoomStore pinned head
 *   cursors    keyPath "room"          { room, seq, lastMsgId }   RoomStore cursor
 *   roomKeys   keyPath [room, epoch]   { room, epoch, key: RoomKey without raw bytes }
 *   bundles    keyPath [room, id]      { room, id, bytes }
 *   seen       keyPath [room, id]      { room, id }               replay guard
 *   timeline   keyPath [room, key]     TimelineItem (decrypted messages, membership, rejections)
 *
 * Nothing in here is trusted by the protocol code on load: the session
 * re-verifies the log, bundles and room keys (see chat-client store.ts).
 */
export const DB_NAME = "claudelaborate";
export const DB_VERSION = 1;

export const STORES = ["identity", "nicknames", "rooms", "heads", "cursors", "roomKeys", "bundles", "seen", "timeline"] as const;
export type StoreName = (typeof STORES)[number];
/** Stores holding per-room protocol and history state. */
export const ROOM_STORES: readonly StoreName[] = ["heads", "cursors", "roomKeys", "bundles", "seen", "timeline"];

export function promisify<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function done(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error ?? new DOMException("transaction aborted", "AbortError"));
  });
}

export function openDatabase(factory: IDBFactory = indexedDB, name = DB_NAME): Promise<Db> {
  return new Promise((resolve, reject) => {
    const request = factory.open(name, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      const create = (store: string, keyPath?: string | string[]) => {
        if (!db.objectStoreNames.contains(store)) db.createObjectStore(store, keyPath ? { keyPath } : undefined);
      };
      create("identity");
      create("nicknames", "id");
      create("rooms", "room");
      create("heads", "room");
      create("cursors", "room");
      create("roomKeys", ["room", "epoch"]);
      create("bundles", ["room", "id"]);
      create("seen", ["room", "id"]);
      create("timeline", ["room", "key"]);
    };
    request.onsuccess = () => resolve(new Db(request.result));
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error("the database is open in an older version of this app in another tab"));
  });
}

/** Key range covering every `[room, ...]` key of one room. Arrays sort after every other key type. */
export const roomRange = (room: string): IDBKeyRange => IDBKeyRange.bound([room], [room, []]);

export class Db {
  constructor(readonly raw: IDBDatabase) {
    // Another tab upgrading the schema: let it, this tab will need a reload.
    raw.onversionchange = () => raw.close();
  }

  async get<T>(store: StoreName, key: IDBValidKey): Promise<T | undefined> {
    const tx = this.raw.transaction(store, "readonly");
    return (await promisify(tx.objectStore(store).get(key))) as T | undefined;
  }

  async getAll<T>(store: StoreName, query?: IDBKeyRange | null): Promise<T[]> {
    const tx = this.raw.transaction(store, "readonly");
    return (await promisify(tx.objectStore(store).getAll(query ?? null))) as T[];
  }

  async put(store: StoreName, value: unknown, key?: IDBValidKey): Promise<void> {
    const tx = this.raw.transaction(store, "readwrite");
    tx.objectStore(store).put(value, key);
    await done(tx);
  }

  async delete(store: StoreName, key: IDBValidKey | IDBKeyRange): Promise<void> {
    const tx = this.raw.transaction(store, "readwrite");
    tx.objectStore(store).delete(key);
    await done(tx);
  }

  async count(store: StoreName, key: IDBValidKey | IDBKeyRange): Promise<number> {
    const tx = this.raw.transaction(store, "readonly");
    return promisify(tx.objectStore(store).count(key));
  }

  /** Runs `fn` in one read-write transaction over `stores` and waits for it to commit. */
  async write(stores: StoreName[], fn: (tx: IDBTransaction) => void): Promise<void> {
    const tx = this.raw.transaction(stores, "readwrite");
    fn(tx);
    await done(tx);
  }

  close(): void {
    this.raw.close();
  }
}
