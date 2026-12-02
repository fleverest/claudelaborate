/**
 * Test harness: RoomSessions talking to the real Room Durable Object inside
 * the Workers test pool, through a socket wrapper that can play a hostile
 * server (drop, alter, replay or inject frames).
 */
import { exports } from "cloudflare:workers";
import { buildKeyBundle, generateIdentity, type Identity } from "chat-crypto";
import { MemoryStore, newRoomId, RoomSession, type SessionEvents, type SessionOptions, type SocketFactory, type SocketLike } from "../../src/index.js";

export const SERVER = "https://example.com";
export type Frame = Record<string, any>;

/** Returns the frames to deliver instead of `frame` (empty to drop it). */
export type Inbound = (frame: Frame, socket: TapSocket) => Frame[] | Frame | null | undefined;
export type Outbound = (frame: Frame, socket: TapSocket) => Frame | null | undefined;

/** A socket that passes frames through `tap.inbound` / `tap.outbound`. */
export class TapSocket implements SocketLike {
  private readonly listeners = new Map<string, ((event: any) => void)[]>();
  closed = false;
  /** Every frame the server sent on this socket, before tampering. */
  readonly received: Frame[] = [];

  constructor(
    readonly ws: WebSocket,
    readonly tap: Tap,
  ) {
    ws.addEventListener("message", (event) => {
      const frame = JSON.parse(event.data as string) as Frame;
      this.received.push(frame);
      const out = tap.inbound ? tap.inbound(frame, this) : frame;
      const frames = out == null ? [] : Array.isArray(out) ? out : [out];
      for (const f of frames) this.deliver(f);
    });
    ws.addEventListener("close", (event) => this.fireClose(event.code, event.reason));
    ws.accept();
  }

  /** Hands a frame to the session as if the server had sent it. */
  deliver(frame: Frame): void {
    for (const listener of this.listeners.get("message") ?? []) listener({ data: JSON.stringify(frame) });
  }

  private fireClose(code: number, reason: string): void {
    if (this.closed) return;
    this.closed = true;
    for (const listener of this.listeners.get("close") ?? []) listener({ code, reason });
  }

  /** Simulates a dropped connection: the server socket goes away and the session sees an abnormal close. */
  kill(): void {
    try {
      this.ws.close(1000, "test drop");
    } catch {
      // already closed
    }
    this.fireClose(1006, "dropped");
  }

  send(data: string): void {
    const frame = JSON.parse(data) as Frame;
    const out = this.tap.outbound ? this.tap.outbound(frame, this) : frame;
    if (out) this.ws.send(JSON.stringify(out));
  }

  close(code?: number, reason?: string): void {
    try {
      this.ws.close(code, reason);
    } catch {
      // already closed
    }
    this.fireClose(code ?? 1000, reason ?? "");
  }

  addEventListener(type: string, listener: (event: any) => void): void {
    const list = this.listeners.get(type) ?? [];
    list.push(listener);
    this.listeners.set(type, list);
  }
}

export interface Tap {
  inbound?: Inbound;
  outbound?: Outbound;
  sockets: TapSocket[];
}

/** A socket factory for the Workers pool, with a tap that tests can change at any time. */
export function tapFactory(): { factory: SocketFactory; tap: Tap; current(): TapSocket } {
  const tap: Tap = { sockets: [] };
  const factory: SocketFactory = async (url) => {
    const response = await exports.default.fetch(url.replace(/^ws/, "http"), { headers: { Upgrade: "websocket" } });
    if (!response.webSocket) throw new Error(`no upgrade: ${response.status}`);
    const socket = new TapSocket(response.webSocket, tap);
    tap.sockets.push(socket);
    return socket;
  };
  return { factory, tap, current: () => tap.sockets[tap.sockets.length - 1] };
}

export interface Person {
  name: string;
  identity: Identity;
  bundle: Uint8Array;
}

export async function person(name: string): Promise<Person> {
  const { identity } = await generateIdentity();
  return { name, identity, bundle: await buildKeyBundle(identity) };
}

export interface Client {
  person: Person;
  session: RoomSession;
  store: MemoryStore;
  tap: Tap;
  current(): TapSocket;
  messages: SessionEvents["message"][];
  rejected: SessionEvents["rejected"][];
  errors: SessionEvents["error"][];
  keys: SessionEvents["key"][];
  membership: SessionEvents["membership"][];
}

/** A session for `who` in `roomId`, recording every event. Not connected yet. */
export function client(who: Person, roomId: string, options: Partial<SessionOptions> & { store?: MemoryStore } = {}): Client {
  const { factory, tap, current } = tapFactory();
  const store = options.store ?? new MemoryStore();
  const session = new RoomSession({
    serverUrl: SERVER,
    roomId,
    identity: who.identity,
    bundle: who.bundle,
    store,
    socketFactory: factory,
    reconnectDelayMs: 20,
    requestTimeoutMs: 5_000,
    allowUnpinnedJoin: true, // most tests join by bare room ID; genesis.test.ts covers the rule
    pingIntervalMs: 0,
    ...options,
  });
  const c: Client = { person: who, session, store, tap, current, messages: [], rejected: [], errors: [], keys: [], membership: [] };
  session.on("message", (m) => c.messages.push(m));
  session.on("rejected", (r) => c.rejected.push(r));
  session.on("error", (e) => c.errors.push(e));
  session.on("key", (k) => c.keys.push(k));
  session.on("membership", (m) => c.membership.push(m));
  return c;
}

/** Polls until `check` returns a truthy value. */
export async function until<T>(check: () => T, what = "condition", timeoutMs = 4_000): Promise<NonNullable<T>> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = check();
    if (value) return value as NonNullable<T>;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

export const settle = (ms = 60): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export const texts = (c: Client): (string | null)[] => c.messages.map((m) => m.text);

/** A room created by `admin`, with `others` added (in order) and all connected. */
export async function roomWith(admin: Person, others: Person[] = [], options: { shareHistory?: boolean } = {}) {
  const roomId = newRoomId();
  const a = client(admin, roomId);
  await a.session.create();
  const rest: Client[] = [];
  for (const other of others) await a.session.addMember(other.bundle, { shareHistory: options.shareHistory });
  for (const other of others) {
    const c = client(other, roomId);
    await c.session.connect();
    rest.push(c);
  }
  return { roomId, admin: a, others: rest };
}
