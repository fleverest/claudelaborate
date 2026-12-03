import { DurableObject } from "cloudflare:workers";
import { decodeBase64Url, encodeBase64Url } from "./base64url";
import { ensureSchema } from "./schema";
import {
  authResponse,
  type Bundle,
  type Bytes,
  type Entry,
  ENTRY_BYTES,
  JOIN_REQUEST_BYTES,
  equal,
  MAX_ENVELOPE_BYTES,
  Op,
  parseBundle,
  parseEntry,
  parseJoinRequest,
  parseEnvelope,
  parseWrap,
  Role,
  ROOM_ID_BYTES,
  sha256,
  verifySigned,
  type Wrap,
  ZERO32,
} from "./wire";
import { mayCreateRooms } from "./creators";

const MAX_ENVELOPE_CHARS = Math.ceil((MAX_ENVELOPE_BYTES * 4) / 3);
const MAX_CID_CHARS = 32;
const MAX_WRAPS = 4096;
const SYNC_DEFAULT_LIMIT = 200;
const SYNC_MAX_LIMIT = 1000;
/** A claimed send or creation time further than this from the server's clock is refused. */
const MAX_CLOCK_SKEW_MS = 10 * 60_000;
/** Sockets that have not authenticated yet, per room. Further upgrades are refused until some finish or time out. */
const MAX_PENDING_SOCKETS = 64;
const MAX_SOCKETS = 2000;
/** WebSocket upgrades per client address per room per minute. */
const MAX_UPGRADES_PER_MINUTE = 120;
/**
 * Per-socket budget for frames after auth: a bucket of `RATE_BURST` tokens
 * refilled at `RATE_PER_SECOND`. A send costs 1, a sync 2, an append 5.
 */
const RATE_BURST = 60;
const RATE_PER_SECOND = 5;
/** A socket that keeps sending while out of budget is closed after this many refused frames in a row. */
const RATE_STRIKES = 30;
/** Pending join requests a room keeps, and how long one stays. */
const MAX_JOIN_REQUESTS = 50;
const JOIN_REQUEST_TTL_MS = 7 * 24 * 60 * 60_000;
export const AUTH_TIMEOUT_MS = 10_000;

/** WebSocket close codes, SPEC.md §8.3. */
export const Close = {
  AUTH_FAILED: 4401,
  NOT_MEMBER: 4403,
  NO_ROOM: 4404,
  AUTH_TIMEOUT: 4408,
  /** The room was created under an earlier, incompatible version of the protocol. */
  OLD_ROOM: 4410,
  /** This server lets only some keys create rooms, and not this one (ROOM_CREATORS, src/creators.ts). */
  CREATE_CLOSED: 4405,
  RATE_LIMITED: 4429,
} as const;

/**
 * Everything the server remembers about one socket. It lives in the socket's
 * attachment so that it survives hibernation; the Room keeps no per-socket
 * state in memory.
 */
export type SocketState =
  /** Challenge sent, no valid `auth` yet. `nonce` is null once an attempt has used it. */
  | { phase: "pending"; nonce: string | null; host: string; room: string; issued_at: number }
  /** Proved possession of `pub` and was authorised for this room. `tokens`, `refilled_at` and `strikes` are its rate budget. */
  | { phase: "ready"; pub: string; connected_at: number; tokens: number; refilled_at: number; strikes: number };

type Frame = Record<string, unknown>;
type Applied =
  | { ok: true; seq: number; removed: Bytes | null }
  | { ok: false; code: "bad_entry" | "bad_wraps" | "bad_bundle" | "log_conflict"; message: string };

const json = (body: unknown, status = 200): Response => Response.json(body, { status });

/** Splits `/room/:id/rest` into the room ID and the path after it. */
export function parseRoomPath(url: string): { roomId: string; rest: string } | null {
  const match = /^\/room\/([^/]+)(\/.*)$/.exec(new URL(url).pathname);
  if (!match) return null;
  try {
    return { roomId: decodeURIComponent(match[1]), rest: match[2] };
  } catch {
    return null; // malformed percent-encoding
  }
}

/**
 * Decodes a room ID from its URL form: 16 bytes as canonical base64url.
 * Non-canonical spellings are refused so that one room has exactly one name.
 */
export function decodeRoomId(text: string): Bytes | null {
  const bytes = decodeBase64Url(text);
  return bytes && bytes.length === ROOM_ID_BYTES && encodeBase64Url(bytes) === text ? bytes : null;
}

/** A client's request id, echoed in the reply: a string of at most 32 characters, or absent. */
const optionalCid = (frame: Record<string, unknown>): string | undefined =>
  typeof frame.cid === "string" && frame.cid.length <= 32 ? frame.cid : undefined;

const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

/** Decodes a base64url frame field that must be exactly `length` bytes. */
function field(value: unknown, length: number): Bytes | null {
  if (typeof value !== "string" || value.length > length * 2) return null;
  const bytes = decodeBase64Url(value);
  return bytes && bytes.length === length ? bytes : null;
}

/**
 * One room: its membership log, wrapped room keys and ciphertext.
 *
 * The room authenticates sockets, enforces membership and orders what it
 * stores. It reads only cleartext fields of envelopes, entries and wraps
 * (src/wire.ts) and never holds a key that decrypts anything.
 *
 * Handlers that verify signatures do all their awaiting first and then make
 * every decision and write synchronously, so no other event can interleave
 * between a check and the write that depends on it.
 */
export class Room extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  /** Cache of "the tables exist". Storage is written only once a key creates the room. */
  private schemaReady: boolean | null = null;
  /** Upgrades per client address in the current minute. A cache: losing it on eviction only resets the count. */
  private upgrades = new Map<string, { windowStart: number; count: number }>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    // Answered by the runtime without waking a hibernated room.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"t":"ping"}', '{"t":"pong"}'));
  }

  async fetch(request: Request): Promise<Response> {
    const path = parseRoomPath(request.url);
    if (!path) return json({ error: "not_found" }, 404);
    const roomId = decodeRoomId(path.roomId);
    if (!roomId) return json({ error: "bad_room_id" }, 400);
    if (request.method !== "GET") return json({ error: "method_not_allowed" }, 405);

    switch (path.rest) {
      case "/health":
        return json({ ok: true, room_id: path.roomId, object_id: this.ctx.id.toString() });
      case "/ws":
        return this.acceptSocket(request, roomId);
      default:
        return json({ error: "not_found" }, 404);
    }
  }

  // ---------------------------------------------------------------- sockets

  private async acceptSocket(request: Request, roomId: Bytes): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return json({ error: "upgrade_required" }, 426);
    }
    // Bounds on what an unauthenticated caller can make this room hold.
    const sockets = this.ctx.getWebSockets();
    const pending = sockets.filter((ws) => (ws.deserializeAttachment() as SocketState | null)?.phase === "pending").length;
    if (sockets.length >= MAX_SOCKETS || pending >= MAX_PENDING_SOCKETS || !this.allowUpgrade(request)) {
      return json({ error: "rate_limited" }, 429);
    }

    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const state: SocketState = {
      phase: "pending",
      nonce: encodeBase64Url(nonce),
      // The host the client dialled; its signature must cover the same value.
      host: new URL(request.url).host.toLowerCase(),
      room: encodeBase64Url(roomId),
      issued_at: Date.now(),
    };
    server.serializeAttachment(state);
    this.send(server, { t: "challenge", nonce: state.nonce });

    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(state.issued_at + AUTH_TIMEOUT_MS);
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  /** Counts this upgrade against the caller's address; false once the address is over its budget for the minute. */
  private allowUpgrade(request: Request): boolean {
    const address = request.headers.get("CF-Connecting-IP") ?? "unknown";
    const now = Date.now();
    if (this.upgrades.size > 10_000) this.upgrades.clear();
    const entry = this.upgrades.get(address);
    if (!entry || now - entry.windowStart >= 60_000) {
      this.upgrades.set(address, { windowStart: now, count: 1 });
      return true;
    }
    entry.count += 1;
    return entry.count <= MAX_UPGRADES_PER_MINUTE;
  }

  /** Whether this room's tables exist, i.e. whether some key has created the room. */
  private hasSchema(): boolean {
    if (this.schemaReady === null) {
      this.schemaReady =
        this.sql.exec("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'meta'").toArray().length > 0;
      // A room created before a table was added gets it now; every statement is IF NOT EXISTS.
      if (this.schemaReady) ensureSchema(this.sql);
    }
    return this.schemaReady;
  }

  /**
   * Charges `cost` to the socket's budget. Returns false, after telling the
   * client, if the socket is out of budget; a socket that keeps going is closed.
   */
  private charge(ws: WebSocket, state: SocketState & { phase: "ready" }, cost: number, cid: unknown): boolean {
    const now = Date.now();
    const tokens = Math.min(RATE_BURST, state.tokens + ((now - state.refilled_at) / 1000) * RATE_PER_SECOND);
    if (tokens >= cost) {
      ws.serializeAttachment({ ...state, tokens: tokens - cost, refilled_at: now, strikes: 0 } satisfies SocketState);
      return true;
    }
    const strikes = state.strikes + 1;
    ws.serializeAttachment({ ...state, tokens, refilled_at: now, strikes } satisfies SocketState);
    if (strikes >= RATE_STRIKES) this.close(ws, Close.RATE_LIMITED, "rate limited");
    else this.error(ws, "rate_limited", "slow down and retry", typeof cid === "string" ? cid : undefined);
    return false;
  }

  /** Closes sockets that have not authenticated in time. */
  async alarm(): Promise<void> {
    const now = Date.now();
    let next: number | null = null;
    for (const ws of this.ctx.getWebSockets()) {
      const state = ws.deserializeAttachment() as SocketState | null;
      if (state?.phase !== "pending") continue;
      const deadline = state.issued_at + AUTH_TIMEOUT_MS;
      if (deadline <= now) this.close(ws, Close.AUTH_TIMEOUT, "authentication timeout");
      else next = next === null ? deadline : Math.min(next, deadline);
    }
    if (next !== null) await this.ctx.storage.setAlarm(next);
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const state = ws.deserializeAttachment() as SocketState | null;
    if (!state) return this.close(ws, 1011, "no socket state");

    let frame: Frame | null = null;
    if (typeof message === "string") {
      try {
        const parsed: unknown = JSON.parse(message);
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) frame = parsed as Frame;
      } catch {
        // Not JSON.
      }
    }

    if (state.phase === "pending") {
      // An unauthenticated socket may send one thing: a valid `auth`, or a join request.
      if (frame?.t === "request") return this.onJoinRequest(ws, state, frame);
      if (frame?.t !== "auth") return this.close(ws, Close.AUTH_FAILED, "authenticate first");
      return this.onAuth(ws, state, frame);
    }

    const pub = decodeBase64Url(state.pub)!;
    if (!this.isAuthorized(pub)) return this.close(ws, Close.NOT_MEMBER, "not a member");
    if (!frame) return this.error(ws, "bad_frame", "frames must be JSON objects sent as text");

    switch (frame.t) {
      case "send":
        return this.charge(ws, state, 1, frame.cid) ? this.onSend(ws, pub, frame) : undefined;
      case "sync":
        return this.charge(ws, state, 2, undefined) ? this.onSync(ws, pub, frame) : undefined;
      case "append":
        return this.charge(ws, state, 5, frame.cid) ? this.onAppend(ws, pub, frame) : undefined;
      case "requests":
        return this.charge(ws, state, 2, frame.cid) ? this.onListRequests(ws, pub, frame) : undefined;
      case "dismiss":
        return this.charge(ws, state, 2, frame.cid) ? this.onDismiss(ws, pub, frame) : undefined;
      default:
        return this.error(ws, "bad_frame", "unknown frame type");
    }
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    // 1005 and 1006 mean "no code" and "abnormal"; neither may be sent.
    this.close(ws, code === 1005 || code === 1006 ? 1000 : code, reason);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    this.close(ws, 1011, "socket error");
  }

  // ------------------------------------------------------------------- auth

  /** Verifies the handshake signature (SPEC.md §7) and admits the socket if its key belongs here. */
  private async onAuth(ws: WebSocket, state: SocketState & { phase: "pending" }, frame: Frame): Promise<void> {
    if (state.nonce === null) return this.close(ws, Close.AUTH_FAILED, "nonce already used");
    ws.serializeAttachment({ ...state, nonce: null } satisfies SocketState); // one attempt per nonce

    const pub = field(frame.pub, 32);
    const sig = field(frame.sig, 64);
    const create = frame.create === true;
    const roomId = decodeBase64Url(state.room)!;
    const signed = pub && authResponse(decodeBase64Url(state.nonce)!, roomId, pub, state.host, create);
    if (!pub || !sig || !signed || !(await verifySigned(pub, sig, signed))) {
      return this.close(ws, Close.AUTH_FAILED, "authentication failed");
    }

    // The first key to authenticate to a room with no log, saying it means to
    // create it, becomes its creator. A key that only meant to join must not
    // claim the room by accident and lock the real creator out.
    // Until that happens the room holds no storage at all: its tables are
    // created here, by the first key that proves itself and asks to create.
    if (!this.hasSchema()) {
      if (!create) return this.close(ws, Close.NO_ROOM, "no such room");
      if (!(await mayCreateRooms(this.env.ROOM_CREATORS, pub))) return this.close(ws, Close.CREATE_CLOSED, "creating rooms is closed");
      ensureSchema(this.sql);
      this.schemaReady = true;
      this.setMeta("room_id", roomId.buffer);
    }
    // A log written under an earlier entry format cannot be extended or verified by current clients.
    const stored = this.logHead();
    if (stored && stored.entry.length !== ENTRY_BYTES) return this.close(ws, Close.OLD_ROOM, "room uses an older protocol version");
    const unclaimed = stored === null && this.meta("creator") === null;
    if (unclaimed && !create) return this.close(ws, Close.NO_ROOM, "no such room");
    if (unclaimed && !(await mayCreateRooms(this.env.ROOM_CREATORS, pub))) return this.close(ws, Close.CREATE_CLOSED, "creating rooms is closed");
    if (unclaimed) this.setMeta("creator", pub.buffer);
    if (!this.isAuthorized(pub)) return this.close(ws, Close.NOT_MEMBER, "not a member");

    const now = Date.now();
    ws.serializeAttachment({
      phase: "ready",
      pub: encodeBase64Url(pub),
      connected_at: now,
      tokens: RATE_BURST,
      refilled_at: now,
      strikes: 0,
    } satisfies SocketState);
    const head = this.logHead();
    this.send(ws, {
      t: "ready",
      epoch: this.epoch(),
      rekey_pending: this.rekeyPending(),
      log_head: head?.seq ?? null,
      log_hash: head ? encodeBase64Url(head.hash) : null,
      msg_head: this.msgHead(),
    });
  }

  // ---------------------------------------------------------- join requests

  /**
   * Stores a request to be added (SPEC.md §6.5). Needs no auth: the request is
   * signed by the key it asks to add and names this room. The socket is closed
   * afterwards; the requester connects normally once an admin has added it.
   */
  private async onJoinRequest(ws: WebSocket, state: SocketState & { phase: "pending" }, frame: Frame): Promise<void> {
    if (state.nonce === null) return this.close(ws, Close.AUTH_FAILED, "one attempt per socket");
    ws.serializeAttachment({ ...state, nonce: null } satisfies SocketState);
    const fail = (code: string, message: string) => {
      this.send(ws, { t: "error", code, message });
      this.close(ws, 1000, code);
    };
    const bytes = field(frame.request, JOIN_REQUEST_BYTES);
    const request = bytes && parseJoinRequest(bytes);
    if (!request || !equal(request.roomId, decodeBase64Url(state.room)!)) return fail("bad_request", "not a join request for this room");
    const pub = request.bundle.ed25519;
    if (
      !(await verifySigned(pub, request.bundle.sig, request.bundle.signed)) ||
      !(await verifySigned(pub, request.sig, request.signed))
    ) {
      return fail("bad_signature", "the request or its bundle does not verify");
    }
    if (Math.abs(request.createdAt - Date.now()) > MAX_CLOCK_SKEW_MS) return fail("clock_skew", "created_at is too far from the server's clock");

    // Synchronous from here.
    if (!this.hasSchema() || this.logHead() === null) return this.close(ws, Close.NO_ROOM, "no such room");
    if (this.roleOf(pub) !== Role.NONE) return fail("already_member", "this key is already a member");
    this.pruneJoinRequests();
    const pending = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM join_requests WHERE pub != ?", pub.buffer).one().n;
    if (pending >= MAX_JOIN_REQUESTS) return fail("too_many_requests", "this room has too many pending requests");
    this.sql.exec(
      "INSERT OR REPLACE INTO join_requests (pub, request, received_at) VALUES (?, ?, ?)",
      pub.buffer,
      request.bytes.buffer,
      Date.now(),
    );
    this.send(ws, { t: "requested" });
    this.close(ws, 1000, "requested");
    const pushed = JSON.stringify({ t: "join_request", request: encodeBase64Url(request.bytes) });
    for (const admin of this.adminSockets()) this.sendRaw(admin, pushed);
  }

  /** Lists pending join requests to an admin. */
  private onListRequests(ws: WebSocket, pub: Bytes, frame: Frame): void {
    const cid = optionalCid(frame);
    if (this.roleOf(pub) !== Role.ADMIN) return this.error(ws, "not_admin", "only admins see join requests", cid);
    this.pruneJoinRequests();
    const rows = this.sql
      .exec<{ request: ArrayBuffer }>("SELECT request FROM join_requests ORDER BY received_at")
      .toArray()
      .map((row) => encodeBase64Url(new Uint8Array(row.request)));
    this.send(ws, { t: "requests", requests: rows, ...(cid === undefined ? {} : { cid }) });
  }

  /** Drops a pending join request, at an admin's word. */
  private onDismiss(ws: WebSocket, pub: Bytes, frame: Frame): void {
    const cid = optionalCid(frame);
    if (this.roleOf(pub) !== Role.ADMIN) return this.error(ws, "not_admin", "only admins dismiss join requests", cid);
    const target = field(frame.pub, 32);
    if (!target) return this.error(ws, "bad_frame", "pub must be a 32-byte key", cid);
    this.closeJoinRequest(target);
    this.send(ws, { t: "dismissed", pub: encodeBase64Url(target), ...(cid === undefined ? {} : { cid }) });
  }

  /** Removes a key's request, if any, and tells the admins it is gone. */
  private closeJoinRequest(pub: Bytes): void {
    const had = this.sql.exec("DELETE FROM join_requests WHERE pub = ? RETURNING pub", pub.buffer).toArray().length > 0;
    if (!had) return;
    const closed = JSON.stringify({ t: "request_closed", pub: encodeBase64Url(pub) });
    for (const admin of this.adminSockets()) this.sendRaw(admin, closed);
  }

  private pruneJoinRequests(): void {
    this.sql.exec("DELETE FROM join_requests WHERE received_at < ?", Date.now() - JOIN_REQUEST_TTL_MS);
  }

  private adminSockets(): WebSocket[] {
    return this.readySockets()
      .filter((socket) => this.roleOf(decodeBase64Url(socket.pub)!) === Role.ADMIN)
      .map((socket) => socket.ws);
  }

  /** Whether `pub` may use this room: a current member, or the creator before GENESIS exists. */
  private isAuthorized(pub: Bytes): boolean {
    if (this.roleOf(pub) !== Role.NONE) return true;
    if (this.logHead() !== null) return false;
    const creator = this.meta("creator");
    return creator instanceof ArrayBuffer && equal(new Uint8Array(creator), pub);
  }

  // --------------------------------------------------------------- messages

  /** Checks an envelope (SPEC.md §8.3), stores it under the next sequence number and relays it. */
  private async onSend(ws: WebSocket, pub: Bytes, frame: Frame): Promise<void> {
    const { cid, env } = frame;
    if (typeof cid !== "string" || cid.length > MAX_CID_CHARS) {
      return this.error(ws, "bad_frame", `cid must be a string of at most ${MAX_CID_CHARS} characters`);
    }
    const bytes = typeof env === "string" && env.length <= MAX_ENVELOPE_CHARS ? decodeBase64Url(env) : null;
    const envelope = bytes && parseEnvelope(bytes);
    if (!bytes || !envelope || !equal(envelope.roomId, this.roomId())) {
      return this.error(ws, "bad_envelope", "env is not a valid envelope for this room", cid);
    }
    if (!equal(envelope.sender, pub)) {
      return this.error(ws, "sender_mismatch", "the envelope's sender is not this socket's key", cid);
    }
    if (!(await verifySigned(pub, envelope.sig, envelope.signed))) {
      return this.error(ws, "bad_signature", "the envelope's signature does not verify", cid);
    }
    if (Math.abs(envelope.sentAt - Date.now()) > MAX_CLOCK_SKEW_MS) {
      return this.error(ws, "clock_skew", "sent_at is too far from the server's clock", cid);
    }
    const msgId = (await sha256(envelope.signed)).slice(0, 16);

    // Synchronous from here: no other event runs between these checks and the insert.
    if (!this.isAuthorized(pub)) return this.close(ws, Close.NOT_MEMBER, "not a member");
    if (this.logHead() === null) return this.error(ws, "no_room", "append a GENESIS entry first", cid);
    if (envelope.epoch !== this.epoch()) return this.error(ws, "stale_epoch", "not the current epoch", cid);
    // The sender must have seen every log entry: no sending in ignorance of a membership change.
    if (!equal(envelope.logHead, this.logHead()!.hash)) {
      return this.error(ws, "stale_log", "the envelope does not name the current log head", cid);
    }
    if (this.rekeyPending()) return this.error(ws, "rekey_required", "append a REKEY entry first", cid);
    if (this.sql.exec("SELECT 1 FROM messages WHERE msg_id = ?", msgId.buffer).toArray().length > 0) {
      return this.error(ws, "duplicate", "this envelope is already stored", cid);
    }

    const at = Date.now();
    const { seq } = this.sql
      .exec<{ seq: number }>(
        "INSERT INTO messages (msg_id, epoch, sender, received_at, envelope) VALUES (?, ?, ?, ?, ?) RETURNING seq",
        msgId.buffer,
        envelope.epoch,
        pub.buffer,
        at,
        bytes.buffer,
      )
      .one();

    this.send(ws, { t: "ack", cid, seq, at });
    const relayed = JSON.stringify({ t: "msg", seq, at, env: encodeBase64Url(bytes) });
    for (const other of this.readySockets()) {
      if (other.ws !== ws) this.sendRaw(other.ws, relayed);
    }
  }

  /** Replays log entries above `log_after`, then stored messages above `msg_after`. */
  private onSync(ws: WebSocket, pub: Bytes, frame: Frame): void {
    const logAfter = frame.log_after ?? -1; // absent: from the first entry
    const after = frame.msg_after ?? 0;
    const requested = frame.limit ?? SYNC_DEFAULT_LIMIT;
    // Echoed on every frame of this replay, so the client can tell replay from a live push.
    const id = frame.id;
    if (id !== undefined && (typeof id !== "string" || id.length > MAX_CID_CHARS)) {
      return this.error(ws, "bad_frame", `id must be a string of at most ${MAX_CID_CHARS} characters`);
    }
    const mark = id === undefined ? {} : { sync: id };
    if (logAfter !== -1 && !isCount(logAfter)) {
      return this.error(ws, "bad_frame", "log_after must be a non-negative integer or absent");
    }
    if (!isCount(after)) return this.error(ws, "bad_frame", "msg_after must be a non-negative integer");
    if (!isCount(requested)) return this.error(ws, "bad_frame", "limit must be a non-negative integer");
    const limit = Math.min(requested, SYNC_MAX_LIMIT); // 0: the log only

    const entries = this.sql
      .exec<{ seq: number; entry: ArrayBuffer }>("SELECT seq, entry FROM log WHERE seq > ? ORDER BY seq", logAfter)
      .toArray();
    for (const row of entries) this.send(ws, { ...this.logFrame(row.seq, new Uint8Array(row.entry), pub), ...mark });

    // One row beyond the limit tells us whether more remain.
    const rows = this.sql
      .exec<{ seq: number; received_at: number; envelope: ArrayBuffer }>(
        "SELECT seq, received_at, envelope FROM messages WHERE seq > ? ORDER BY seq LIMIT ?",
        after,
        limit + 1,
      )
      .toArray();
    const more = rows.length > limit;
    for (const row of rows.slice(0, limit)) {
      this.send(ws, {
        t: "msg",
        seq: row.seq,
        at: row.received_at,
        env: encodeBase64Url(new Uint8Array(row.envelope)),
        ...mark,
      });
    }
    const replayed = rows.slice(0, limit);
    this.send(ws, {
      t: "synced",
      log_head: this.logHead()?.seq ?? null,
      msg_head: this.msgHead(),
      // The last message this replay covered; the next page starts after it.
      msg_through: replayed.length > 0 ? replayed[replayed.length - 1].seq : after,
      more,
      ...mark,
    });
  }

  // ------------------------------------------------------------- membership

  /** Validates a signed log entry and its wraps (SPEC.md §6, §9), applies it and relays it. */
  private async onAppend(ws: WebSocket, pub: Bytes, frame: Frame): Promise<void> {
    const { cid } = frame;
    if (typeof cid !== "string" || cid.length > MAX_CID_CHARS) {
      return this.error(ws, "bad_frame", `cid must be a string of at most ${MAX_CID_CHARS} characters`);
    }
    const entryBytes = field(frame.entry, 260);
    const entry = entryBytes && parseEntry(entryBytes);
    if (!entryBytes || !entry || !equal(entry.roomId, this.roomId())) {
      return this.error(ws, "bad_entry", "entry is not a valid log entry for this room", cid);
    }
    if (!equal(entry.signer, pub)) {
      return this.error(ws, "bad_entry", "the entry's signer is not this socket's key", cid);
    }

    const rawWraps = frame.wraps ?? [];
    if (!Array.isArray(rawWraps) || rawWraps.length > MAX_WRAPS) {
      return this.error(ws, "bad_wraps", `wraps must be an array of at most ${MAX_WRAPS} records`, cid);
    }
    const wraps: Wrap[] = [];
    for (const raw of rawWraps) {
      const bytes = field(raw, 128);
      const wrap = bytes && parseWrap(bytes);
      if (!wrap) return this.error(ws, "bad_wraps", "each wrap must be a 128-byte record", cid);
      wraps.push(wrap);
    }

    if (!(await verifySigned(entry.signer, entry.sig, entry.signed))) {
      return this.error(ws, "bad_entry", "the entry's signature does not verify", cid);
    }
    const hash = await sha256(entryBytes);

    // An entry that brings a key into the room carries that key's bundle, so
    // that members can wrap room keys for it. The bundle is signed by the key
    // itself; the server checks that only to keep garbage out.
    if (Math.abs(entry.createdAt - Date.now()) > MAX_CLOCK_SKEW_MS) {
      return this.error(ws, "clock_skew", "created_at is too far from the server's clock", cid);
    }
    const bundleBytes = field(frame.bundle, 138);
    const parsedBundle = bundleBytes && parseBundle(bundleBytes);
    const bundle =
      parsedBundle &&
      equal(parsedBundle.ed25519, entry.subject) &&
      equal(await sha256(parsedBundle.bytes), entry.bundleHash) &&
      (await verifySigned(parsedBundle.ed25519, parsedBundle.sig, parsedBundle.signed))
        ? parsedBundle
        : null;

    // Synchronous from here: validation against the head and the writes are one step.
    if (!this.isAuthorized(pub)) return this.close(ws, Close.NOT_MEMBER, "not a member");
    const applied = this.ctx.storage.transactionSync(() =>
      this.applyEntry(entry, entryBytes, hash, wraps, bundle, frame.bundle !== undefined),
    );
    if (!applied.ok) {
      const head = this.logHead();
      return this.send(ws, {
        t: "error",
        code: applied.code,
        message: applied.message,
        cid,
        ...(applied.code === "log_conflict"
          ? { head: head?.seq ?? null, hash: head ? encodeBase64Url(head.hash) : null }
          : {}),
      });
    }

    this.send(ws, { t: "appended", cid, seq: applied.seq, hash: encodeBase64Url(hash) });
    if (entry.op === Op.ADD) this.closeJoinRequest(entry.subject);
    for (const other of this.readySockets()) {
      const otherPub = decodeBase64Url(other.pub)!;
      if (other.ws !== ws) this.send(other.ws, this.logFrame(applied.seq, entryBytes, otherPub));
      // A removed member sees the entry that removed them, then loses the socket.
      if (applied.removed && equal(otherPub, applied.removed)) {
        this.close(other.ws, Close.NOT_MEMBER, "removed from room");
      }
    }
  }

  /**
   * Checks `entry` against the current state by the rules of SPEC.md §6.2–6.3
   * and, if it is valid, writes it. Runs inside a transaction.
   */
  private applyEntry(
    entry: Entry,
    entryBytes: Bytes,
    hash: Bytes,
    wraps: Wrap[],
    bundle: Bundle | null,
    bundleGiven: boolean,
  ): Applied {
    const bad = (message: string): Applied => ({ ok: false, code: "bad_entry", message });

    const head = this.logHead();
    if (entry.seq !== (head ? head.seq + 1 : 0) || !equal(entry.prevHash, head?.hash ?? ZERO32)) {
      return { ok: false, code: "log_conflict", message: "entry does not extend the head of the log" };
    }
    const current = head ? parseEntry(head.entry)! : null;
    const currentEpoch = current?.epoch ?? 0;
    const currentCommit = current?.keyCommit ?? ZERO32;

    const key = encodeBase64Url;
    const members = new Map<string, number>();
    for (const row of this.sql.exec<{ pub: ArrayBuffer; role: number }>("SELECT pub, role FROM members")) {
      members.set(key(new Uint8Array(row.pub)), row.role);
    }
    const signerRole = members.get(key(entry.signer)) ?? Role.NONE;
    const subjectRole = members.get(key(entry.subject)) ?? Role.NONE;
    const isAdmin = signerRole === Role.ADMIN;
    const subjectIsSigner = equal(entry.subject, entry.signer);
    const subjectIsZero = equal(entry.subject, ZERO32);
    const grantsRole = entry.role === Role.MEMBER || entry.role === Role.ADMIN;

    const after = new Map(members);
    let rotates = false;
    let removed: Bytes | null = null;
    switch (entry.op) {
      case Op.GENESIS:
        if (head !== null || !subjectIsSigner || entry.role !== Role.ADMIN) return bad("invalid GENESIS");
        rotates = true;
        after.set(key(entry.subject), Role.ADMIN);
        break;
      case Op.ADD:
        if (!isAdmin || subjectIsZero || subjectRole !== Role.NONE || !grantsRole) return bad("invalid ADD");
        rotates = true;
        after.set(key(entry.subject), entry.role);
        break;
      case Op.REMOVE:
        // Removing yourself would mean choosing the key you are meant to lose; use LEAVE.
        if (!isAdmin || subjectRole === Role.NONE || subjectIsSigner || entry.role !== Role.NONE) {
          return bad("invalid REMOVE");
        }
        rotates = true;
        removed = entry.subject;
        after.delete(key(entry.subject));
        break;
      case Op.LEAVE:
        if (signerRole === Role.NONE || !subjectIsSigner || entry.role !== Role.NONE) return bad("invalid LEAVE");
        removed = entry.subject;
        after.delete(key(entry.subject));
        break;
      case Op.REKEY:
        if (signerRole === Role.NONE || !subjectIsZero || entry.role !== Role.NONE) return bad("invalid REKEY");
        rotates = true;
        break;
      case Op.SET_ROLE:
        if (!isAdmin || subjectRole === Role.NONE || !grantsRole) return bad("invalid SET_ROLE");
        after.set(key(entry.subject), entry.role);
        break;
      default:
        return bad("unknown op");
    }

    if (after.size > 0 && ![...after.values()].includes(Role.ADMIN)) {
      return bad("the room would be left without an admin");
    }
    if (rotates) {
      // The commitment must be new: non-zero and unlike every earlier one.
      // Clients enforce the same rule, and the server must never accept an
      // entry they would reject, or one member could wreck the log for all.
      const reused =
        equal(entry.keyCommit, ZERO32) ||
        this.sql
          .exec<{ entry: ArrayBuffer }>("SELECT entry FROM log")
          .toArray()
          .some((row) => equal(new Uint8Array(row.entry).subarray(99, 131), entry.keyCommit));
      if (entry.epoch !== currentEpoch + 1 || reused) {
        return bad("a rotating entry must advance the epoch by one and carry a new key_commit");
      }
    } else if (entry.epoch !== currentEpoch || !equal(entry.keyCommit, currentCommit)) {
      return bad("a non-rotating entry must repeat the epoch and key_commit");
    }

    // A rotating entry carries the new key for exactly the members it leaves in the room.
    if (!rotates && wraps.length > 0) return { ok: false, code: "bad_wraps", message: "this entry takes no wraps" };
    const owed = new Set(after.keys());
    const history = new Set<number>();
    for (const wrap of wraps) {
      if (wrap.keyEpoch === entry.epoch) {
        if (!owed.delete(key(wrap.recipient))) {
          return { ok: false, code: "bad_wraps", message: "wrap for a non-member, or a repeated wrap" };
        }
      } else if (
        // On ADD, the new member may also be handed earlier epochs' keys (SPEC.md §6.4).
        entry.op === Op.ADD &&
        equal(wrap.recipient, entry.subject) &&
        wrap.keyEpoch >= 1 &&
        wrap.keyEpoch < entry.epoch &&
        !history.has(wrap.keyEpoch)
      ) {
        history.add(wrap.keyEpoch);
      } else {
        return { ok: false, code: "bad_wraps", message: "wrap for the wrong epoch or recipient" };
      }
    }
    if (rotates && owed.size > 0) {
      return { ok: false, code: "bad_wraps", message: "every member needs a wrap for the new epoch" };
    }

    const addsKey = entry.op === Op.GENESIS || entry.op === Op.ADD;
    if (!addsKey && !equal(entry.bundleHash, ZERO32)) return bad("this entry must not carry a bundle hash");
    if (addsKey ? bundle === null : bundleGiven) {
      return {
        ok: false,
        code: "bad_bundle",
        message: addsKey ? "GENESIS and ADD need the subject's key bundle, matching the entry's bundle hash" : "this entry takes no bundle",
      };
    }

    this.sql.exec(
      "INSERT INTO log (seq, hash, entry, received_at) VALUES (?, ?, ?, ?)",
      entry.seq,
      hash.buffer,
      entryBytes.buffer,
      Date.now(),
    );
    if (entry.op === Op.GENESIS || entry.op === Op.ADD) {
      this.sql.exec(
        "INSERT INTO members (pub, role, added_seq) VALUES (?, ?, ?)",
        entry.subject.buffer,
        entry.role,
        entry.seq,
      );
      this.sql.exec(
        "INSERT OR REPLACE INTO bundles (pub, bundle) VALUES (?, ?)",
        entry.subject.buffer,
        bundle!.bytes.buffer,
      );
    } else if (entry.op === Op.SET_ROLE) {
      this.sql.exec("UPDATE members SET role = ? WHERE pub = ?", entry.role, entry.subject.buffer);
    } else if (removed) {
      this.sql.exec("DELETE FROM bundles WHERE pub = ?", removed.buffer);
      this.sql.exec("DELETE FROM members WHERE pub = ?", removed.buffer);
      this.sql.exec("DELETE FROM wraps WHERE recipient = ?", removed.buffer);
    }
    for (const wrap of wraps) {
      this.sql.exec(
        "INSERT INTO wraps (log_seq, recipient, key_epoch, wrap) VALUES (?, ?, ?, ?)",
        entry.seq,
        wrap.recipient.buffer,
        wrap.keyEpoch,
        wrap.bytes.buffer,
      );
    }
    this.setMeta("epoch", entry.epoch);
    // A departed member still holds the current key until someone rotates it.
    if (entry.op === Op.LEAVE) this.setMeta("rekey_pending", 1);
    else if (rotates) this.setMeta("rekey_pending", 0);

    return { ok: true, seq: entry.seq, removed };
  }

  /**
   * A `log` frame for one recipient: the entry, only that recipient's wraps,
   * and, for the entry that added a current member, that member's bundle.
   */
  private logFrame(seq: number, entryBytes: Uint8Array, recipient: Bytes): Frame {
    const wraps = this.sql
      .exec<{ wrap: ArrayBuffer }>(
        "SELECT wrap FROM wraps WHERE log_seq = ? AND recipient = ? ORDER BY key_epoch",
        seq,
        recipient.buffer,
      )
      .toArray()
      .map((row) => encodeBase64Url(new Uint8Array(row.wrap)));
    const frame: Frame = { t: "log", seq, entry: encodeBase64Url(entryBytes), wraps };
    const entry = parseEntry(entryBytes)!;
    if (entry.op === Op.GENESIS || entry.op === Op.ADD) {
      // Only the entry that brought the member in this time: an earlier ADD of
      // someone since removed and added again committed to a different bundle.
      const rows = this.sql
        .exec<{ bundle: ArrayBuffer }>(
          "SELECT b.bundle FROM bundles b JOIN members m ON m.pub = b.pub WHERE b.pub = ? AND m.added_seq = ?",
          entry.subject.buffer,
          seq,
        )
        .toArray();
      if (rows.length > 0) frame.bundle = encodeBase64Url(new Uint8Array(rows[0].bundle));
    }
    return frame;
  }

  // ------------------------------------------------------------------ state

  private meta(name: string): SqlStorageValue {
    const rows = this.sql.exec<{ value: SqlStorageValue }>("SELECT value FROM meta WHERE key = ?", name).toArray();
    return rows.length > 0 ? rows[0].value : null;
  }

  private setMeta(name: string, value: SqlStorageValue): void {
    this.sql.exec("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", name, value);
  }

  private roomId(): Bytes {
    return new Uint8Array(this.meta("room_id") as ArrayBuffer);
  }

  /** The current epoch, or 0 before GENESIS. */
  private epoch(): number {
    return (this.meta("epoch") as number | null) ?? 0;
  }

  private rekeyPending(): boolean {
    return this.meta("rekey_pending") === 1;
  }

  private roleOf(pub: Bytes): number {
    const rows = this.sql.exec<{ role: number }>("SELECT role FROM members WHERE pub = ?", pub.buffer).toArray();
    return rows.length > 0 ? rows[0].role : Role.NONE;
  }

  private logHead(): { seq: number; hash: Bytes; entry: Bytes } | null {
    const rows = this.sql
      .exec<{ seq: number; hash: ArrayBuffer; entry: ArrayBuffer }>(
        "SELECT seq, hash, entry FROM log ORDER BY seq DESC LIMIT 1",
      )
      .toArray();
    if (rows.length === 0) return null;
    return { seq: rows[0].seq, hash: new Uint8Array(rows[0].hash), entry: new Uint8Array(rows[0].entry) };
  }

  /** Highest message sequence number assigned so far, or 0 for an empty room. */
  private msgHead(): number {
    return this.sql.exec<{ head: number }>("SELECT COALESCE(MAX(seq), 0) AS head FROM messages").one().head;
  }

  /** Sockets that have authenticated. Pending sockets are never sent room data. */
  private readySockets(): { ws: WebSocket; pub: string }[] {
    const ready = [];
    for (const ws of this.ctx.getWebSockets()) {
      const state = ws.deserializeAttachment() as SocketState | null;
      if (state?.phase === "ready") ready.push({ ws, pub: state.pub });
    }
    return ready;
  }

  private send(ws: WebSocket, frame: Frame): void {
    this.sendRaw(ws, JSON.stringify(frame));
  }

  private sendRaw(ws: WebSocket, text: string): void {
    try {
      ws.send(text);
    } catch {
      // The socket is closing; its owner catches up with `sync` on reconnect.
    }
  }

  private close(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Already closed.
    }
  }

  private error(ws: WebSocket, code: string, message: string, cid?: string): void {
    this.send(ws, cid === undefined ? { t: "error", code, message } : { t: "error", code, message, cid });
  }
}
