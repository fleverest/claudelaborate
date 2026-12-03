/**
 * One open room: owns its `RoomSession`, keeps the timeline in IndexedDB, and
 * handles the "not a member yet" wait. No DOM; the view subscribes with
 * `onChange` and reads the public getters.
 *
 * Joining by link: a key that is not a member is refused by the server with
 * close code 4403 (or 4404 if the room has no log yet). The controller then
 * shows what to send to an admin and simply tries again every `pollMs` (and
 * when asked). Once an admin has added the key, the next attempt succeeds and
 * the session syncs; nothing else is needed from the user.
 */
import { type JoinRequestInfo, requestToJoin, RoomSession, type SessionError, type SocketFactory } from "chat-client";
import { Role } from "chat-crypto";
import type { AppStore, StoredIdentity } from "./appstore.js";
import {
  fromKeyEvent,
  fromMembership,
  fromMessage,
  fromRejected,
  supersededRejection,
  type TimelineItem,
} from "./timeline.js";

export type RoomPhase =
  | "starting"
  /** Another tab of this app has this room open. */
  | "locked"
  | "connecting"
  | "ready"
  | "reconnecting"
  /** The server refused this key: not (yet) a member. Retrying periodically. */
  | "waiting"
  /** The network failed before the first sync; retrying. */
  | "offline"
  /** The verified log says this identity was removed or left. */
  | "removed"
  /** A verification or protocol failure; see `error`. */
  | "failed"
  | "closed";

export interface ControllerOptions {
  app: AppStore;
  stored: StoredIdentity;
  room: string;
  serverUrl: string;
  /** Create the room (GENESIS) if its log is empty. Only when the user asked to create it (SPEC §7). */
  create: boolean;
  /** The GENESIS hash the room must start with, when known (from the link or an earlier session). */
  genesis?: string | null;
  socketFactory?: SocketFactory;
  /** Interval between membership checks while waiting to be added. */
  pollMs?: number;
  /** Retry interval after a network failure before the first sync. */
  offlineRetryMs?: number;
  /** Serialize rooms across tabs. Default: navigator.locks when present. */
  locks?: LockManager | null;
  /** Session options for tests. */
  sessionOptions?: { requestTimeoutMs?: number; reconnectDelayMs?: number; pingIntervalMs?: number };
}

const WAITING_CODES = new Set(["not_member", "no_room"]);
const NETWORK_CODES = new Set(["disconnected", "timeout", "closed"]);

export class RoomController {
  /** `b64u` hash of the room's GENESIS entry, once known; goes into the room link. */
  genesis: string | null = null;
  /** Admins: pending requests to join, verified, oldest first. */
  joinRequests: JoinRequestInfo[] = [];
  /** Waiting to be added: when this browser asked to join, and the fingerprint it asked with. */
  requested: { at: number; fingerprint: string } | null = null;
  private waitingChecks = 0;
  readonly room: string;
  phase: RoomPhase = "starting";
  /** Why the server refused us while `waiting`: "not_member" or "no_room". */
  waitingReason: string | null = null;
  error: { code: string; message: string } | null = null;
  nextAttemptAt: number | null = null;
  /** Identity strings of whoever added this identity (from the verified log). */
  addedBy: string | null = null;
  /** True once this controller saw this identity become a member while it was waiting. */
  justJoined = false;

  private session: RoomSession | null = null;
  private readonly items = new Map<string, TimelineItem>();
  private readonly listeners = new Set<() => void>();
  private writes: Promise<unknown> = Promise.resolve();
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private releaseLock: (() => void) | null = null;
  private stopped = false;
  private wasWaiting = false;
  private attempting = false;

  constructor(private readonly options: ControllerOptions) {
    this.room = options.room;
    this.genesis = options.genesis ?? null;
  }

  // ------------------------------------------------------------- reading

  get me(): string {
    return this.options.stored.identity.id;
  }
  get timeline(): TimelineItem[] {
    return [...this.items.values()];
  }
  get members(): ReadonlyMap<string, number> {
    return this.session?.members ?? new Map();
  }
  get epoch(): number {
    return this.session?.epoch ?? 0;
  }
  get rekeyPending(): boolean {
    return this.session?.rekeyPending ?? false;
  }
  get isAdmin(): boolean {
    return this.members.get(this.me) === Role.ADMIN;
  }
  /** True if the session holds a verified key for the current epoch. */
  get canSend(): boolean {
    return this.phase === "ready" && this.session !== null && this.session.availableEpochs.includes(this.session.epoch);
  }

  onChange(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private changed(): void {
    for (const listener of [...this.listeners]) {
      try {
        listener();
      } catch {
        // a view bug must not stop the controller
      }
    }
  }

  private setPhase(phase: RoomPhase): void {
    if (this.phase === phase) return;
    this.phase = phase;
    this.changed();
  }

  // ----------------------------------------------------------- lifecycle

  /** Loads stored history, takes the cross-tab lock, and connects. */
  async open(): Promise<void> {
    for (const item of await this.options.app.getTimeline(this.room)) this.items.set(item.key, item);
    this.changed();
    if (!(await this.acquireLock())) {
      this.setPhase("locked");
      return;
    }
    if (this.stopped) return this.releaseLockNow();
    await this.attempt();
  }

  /** Tries again now (while waiting to be added, offline, or after a failure). */
  async retry(): Promise<void> {
    if (this.stopped || this.attempting) return;
    if (this.phase === "ready" || this.phase === "connecting" || this.phase === "reconnecting" || this.phase === "locked") return;
    this.clearRetry();
    await this.attempt();
  }

  close(): void {
    this.stopped = true;
    this.clearRetry();
    this.session?.close();
    this.session = null;
    this.releaseLockNow();
    this.listeners.clear();
  }

  private clearRetry(): void {
    if (this.retryTimer) clearTimeout(this.retryTimer);
    this.retryTimer = null;
    this.nextAttemptAt = null;
  }

  private scheduleRetry(ms: number): void {
    this.clearRetry();
    if (this.stopped) return;
    this.nextAttemptAt = Date.now() + ms;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      this.nextAttemptAt = null;
      void this.attempt();
    }, ms);
  }

  private async attempt(): Promise<void> {
    if (this.stopped || this.attempting) return;
    this.attempting = true;
    this.error = null;
    this.setPhase("connecting");
    const { app, stored } = this.options;
    const session = new RoomSession({
      serverUrl: this.options.serverUrl,
      roomId: this.room,
      identity: stored.identity,
      bundle: stored.bundle,
      store: app.roomStore(this.room),
      // Room keys stay non-extractable CryptoKeys; their bytes never reach JS
      // memory or storage. Cost: this client cannot share history (§6.4).
      keepRawKeys: false,
      // A log that does not start with this entry is refused: the server cannot swap in another room.
      genesisHash: this.genesis ?? undefined,
      socketFactory: this.options.socketFactory,
      ...this.options.sessionOptions,
    });
    this.session = session;
    this.wire(session);
    try {
      if (this.options.create) await session.create();
      else await session.connect();
      if (this.stopped || this.session !== session) return;
      const record = await app.getRoom(this.room);
      if (record && record.status !== "member") {
        await app.updateRoom(this.room, {
          status: "member",
          // Joining (not creating) with no hash to check against is worth telling the user about.
          joinedUnpinned: !this.options.create && !this.genesis,
        });
      }
      if (!this.genesis && session.genesisHash) {
        this.genesis = session.genesisHash;
        await app.updateRoom(this.room, { genesis: this.genesis });
      }
      if (this.wasWaiting) this.justJoined = true;
      this.waitingReason = null;
      this.requested = null;
      this.setPhase(session.state === "ready" ? "ready" : (session.state as RoomPhase));
      void this.refreshJoinRequests();
    } catch (failure) {
      if (this.stopped || this.session !== session) return;
      const error = failure as SessionError;
      const code = typeof error.code === "string" ? error.code : "internal";
      session.close();
      if (session.state === "removed") {
        await this.markRemoved();
      } else if (WAITING_CODES.has(code)) {
        this.wasWaiting = true;
        this.waitingReason = code;
        this.phase = "waiting";
        // Check often at first, then less: every check wakes the room on the server.
        this.waitingChecks += 1;
        const base = this.options.pollMs ?? 15_000;
        this.scheduleRetry(Math.min(base * 1.5 ** Math.max(0, this.waitingChecks - 4), Math.max(base, 120_000)));
        this.changed();
      } else if (NETWORK_CODES.has(code)) {
        this.error = { code, message: error.message };
        this.phase = "offline";
        this.scheduleRetry(this.options.offlineRetryMs ?? 5_000);
        this.changed();
      } else {
        this.error = { code, message: error.message };
        this.setPhase("failed");
        this.changed();
      }
    } finally {
      this.attempting = false;
    }
  }

  private async markRemoved(): Promise<void> {
    await this.options.app.updateRoom(this.room, { status: "removed" });
    this.setPhase("removed");
  }

  private wire(session: RoomSession): void {
    const mine = () => this.session === session && !this.stopped;
    session.on("message", (message) => {
      if (!mine()) return;
      const item = fromMessage(this.room, message);
      const superseded = supersededRejection(item);
      if (superseded && this.items.has(superseded)) {
        this.items.delete(superseded);
        this.persist(() => this.options.app.deleteTimelineItem(this.room, superseded));
      }
      this.record(item);
    });
    session.on("rejected", (rejected) => {
      if (!mine()) return;
      this.record(fromRejected(this.room, rejected, session.epoch));
    });
    session.on("membership", (event) => {
      if (!mine()) return;
      if (event.op === "ADD" && event.subject === this.me) this.addedBy = event.signer;
      if (event.op === "GENESIS" && event.signer === this.me) this.addedBy = null;
      this.record(fromMembership(this.room, event));
    });
    session.on("key", (event) => {
      if (!mine()) return;
      const item = fromKeyEvent(this.room, event);
      if (item) this.record(item);
      else this.changed();
    });
    session.on("state", (state) => {
      if (!mine()) return;
      if (state === "removed") void this.markRemoved();
      // During the first connect, `attempt` sets the phase once its own bookkeeping is done.
      else if ((state === "ready" || state === "reconnecting") && !this.attempting) this.setPhase(state);
      else if (state === "failed" && this.phase !== "connecting") {
        const error = session.error;
        this.error = error ? { code: error.code, message: error.message } : { code: "failed", message: "the session stopped" };
        this.setPhase("failed");
      }
    });
    session.on("joinRequest", (request) => {
      if (!mine()) return;
      this.joinRequests = [...this.joinRequests.filter((r) => r.id !== request.id), request];
      this.changed();
    });
    session.on("joinRequestClosed", ({ id }) => {
      if (!mine()) return;
      this.joinRequests = this.joinRequests.filter((r) => r.id !== id);
      this.changed();
    });
    session.on("error", () => {
      // Non-fatal errors (a bad bundle, an unsolicited server error) are not
      // shown individually; fatal ones arrive through `state`.
    });
  }

  /** Adds or replaces an item, keeping the time it was first recorded. */
  private record(item: TimelineItem): void {
    const existing = this.items.get(item.key);
    const next = existing ? ({ ...item, recordedAt: existing.recordedAt } as TimelineItem) : item;
    this.items.set(next.key, next);
    this.persist(() => this.options.app.putTimelineItem(next));
    this.changed();
  }

  private persist(write: () => Promise<void>): void {
    this.writes = this.writes.then(write).catch(() => undefined);
  }

  /** Resolves when every timeline write so far has been attempted. */
  flush(): Promise<unknown> {
    return this.writes;
  }

  // ------------------------------------------------------------- actions

  async sendText(text: string): Promise<void> {
    if (!this.session) throw new Error("not connected");
    await this.session.sendText(text);
  }

  /** Adds a member from their verified bundle bytes. `expectedId` is the identity the user confirmed. */
  async addMember(bundle: Uint8Array, expectedId: string, role: number): Promise<void> {
    if (!this.session) throw new Error("not connected");
    await this.session.addMember(bundle, { expectedId, role });
  }

  /**
   * Waiting to be added: leaves a request to join with the room's admins.
   * Returns this identity's fingerprint, for the user to give an admin.
   */
  async requestToJoin(): Promise<string> {
    const { stored } = this.options;
    const result = await requestToJoin({
      serverUrl: this.options.serverUrl,
      roomId: this.genesis ? `${this.room}.${this.genesis}` : this.room,
      identity: stored.identity,
      bundle: stored.bundle,
      socketFactory: this.options.socketFactory,
    });
    this.requested = { at: Date.now(), fingerprint: result.fingerprint };
    this.changed();
    // Check soon: an admin who is online may approve within seconds.
    void this.retry();
    return result.fingerprint;
  }

  /** Admins: reloads the pending requests to join. Quietly empty for anyone else. */
  async refreshJoinRequests(): Promise<void> {
    const session = this.session;
    if (!session || this.phase !== "ready" || !this.isAdmin) {
      if (this.joinRequests.length > 0) (this.joinRequests = []), this.changed();
      return;
    }
    try {
      this.joinRequests = await session.joinRequests();
      this.changed();
    } catch {
      // Not an admin any more, or offline: the list is refreshed on the next connect.
    }
  }

  /** Admins: approves a request, adding that key with `role`. */
  async approveRequest(request: JoinRequestInfo, role: number): Promise<void> {
    if (!this.session) throw new Error("not connected");
    await this.session.approveRequest(request, { role });
    this.joinRequests = this.joinRequests.filter((r) => r.id !== request.id);
    this.changed();
  }

  /** Admins: drops a request without adding anyone. */
  async dismissRequest(id: string): Promise<void> {
    if (!this.session) throw new Error("not connected");
    await this.session.dismissRequest(id);
    this.joinRequests = this.joinRequests.filter((r) => r.id !== id);
    this.changed();
  }

  /** Makes a member an admin. This identity stays an admin. */
  async makeAdmin(id: string): Promise<void> {
    if (!this.session) throw new Error("not connected");
    await this.session.makeAdmin(id);
  }

  /**
   * Removes a member (admins only). The room key is changed in the same step,
   * and the new key is given only to the members who stay: the removed member
   * cannot read anything sent from now on, though they keep what they saw.
   */
  async removeMember(id: string): Promise<void> {
    if (!this.session) throw new Error("not connected");
    await this.session.removeMember(id);
  }

  /**
   * Deletes this chat from this device: its history, keys and record. With
   * `leave`, first leaves the room, so this key stops being a member;
   * otherwise it stays a member and could open the room again from its link.
   * Fails with `last_admin` if this is the only admin and others remain.
   */
  async deleteChat(options: { leave: boolean }): Promise<void> {
    if (options.leave && this.phase === "ready" && this.session) await this.session.leave();
    // Let pending history writes land before deleting, or they would put some of it back.
    await this.flush();
    this.close();
    await this.options.app.forgetRoom(this.room);
  }

  // --------------------------------------------------------------- locks

  private async acquireLock(): Promise<boolean> {
    const locks = this.options.locks !== undefined ? this.options.locks : (globalThis.navigator?.locks ?? null);
    if (!locks) return true;
    return new Promise<boolean>((resolve) => {
      locks
        .request(`claudelaborate-room-${this.room}`, { ifAvailable: true }, (lock) => {
          if (!lock) {
            resolve(false);
            return undefined;
          }
          resolve(true);
          return new Promise<void>((release) => (this.releaseLock = release));
        })
        .catch(() => resolve(true));
    });
  }

  private releaseLockNow(): void {
    this.releaseLock?.();
    this.releaseLock = null;
  }
}
