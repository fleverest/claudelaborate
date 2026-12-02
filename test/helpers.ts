/**
 * A test client that speaks the protocol from the outside. The byte layouts
 * here are written from SPEC.md independently of src/wire.ts, so a mistake in
 * either shows up as a failing test.
 */
import { env, exports } from "cloudflare:workers";
import { expect } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "../src/base64url";
import type { Room } from "../src/room";

export type Frame = Record<string, any>;
type Bytes = Uint8Array<ArrayBuffer>;

export const HOST = "example.com";
export const b64 = encodeBase64Url;
export const unb64 = (text: string): Bytes => decodeBase64Url(text)!;
export const OP = { GENESIS: 1, ADD: 2, REMOVE: 3, LEAVE: 4, REKEY: 5, SET_ROLE: 6 };
export const ZERO32 = new Uint8Array(32);

const SIG_CONTEXT = new TextEncoder().encode("claudelaborate/v1/sig\0");

export function cat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const u32 = (value: number): Bytes => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
};
const u64 = (value: number): Bytes => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
};

export function randomBytes(length: number): Bytes {
  const bytes = new Uint8Array(length);
  // getRandomValues fills at most 65,536 bytes per call.
  for (let i = 0; i < length; i += 65_536) crypto.getRandomValues(bytes.subarray(i, i + 65_536));
  return bytes;
}

// ----------------------------------------------------------------- identities

export interface Identity {
  pub: Bytes;
  id: string;
  /** A signed key bundle, SPEC.md §3, with random bytes for the X25519 key. */
  bundle: Bytes;
  /** Signs `SIG_CONTEXT || body`, as every signature in the spec does. */
  sign(body: Uint8Array): Promise<Bytes>;
}

export async function newIdentity(): Promise<Identity> {
  const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const pub = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  const sign = async (body: Uint8Array): Promise<Bytes> =>
    new Uint8Array(await crypto.subtle.sign("Ed25519", pair.privateKey, cat(SIG_CONTEXT, body)));
  const bundleBody = cat(Uint8Array.of(1, 2), pub, randomBytes(32), u64(Date.now()));
  return { pub, id: b64(pub), bundle: cat(bundleBody, await sign(bundleBody)), sign };
}

// ---------------------------------------------------------------- structures

export interface RoomRef {
  bytes: Bytes;
  id: string;
}

export function newRoom(): RoomRef {
  const bytes = randomBytes(16);
  return { bytes, id: b64(bytes) };
}

export const stubFor = (room: RoomRef): DurableObjectStub<Room> => env.ROOM.get(env.ROOM.idFromName(room.id));

/** The bytes signed to authenticate, SPEC.md §7. */
export function authBody(nonce: Uint8Array, room: Uint8Array, pub: Uint8Array, host = HOST, create = false): Bytes {
  const hostBytes = new TextEncoder().encode(host);
  return cat(Uint8Array.of(1, 4), nonce, room, pub, Uint8Array.of(create ? 1 : 0, hostBytes.length), hostBytes);
}

export interface EntryFields {
  room: Uint8Array;
  seq: number;
  prevHash: Uint8Array;
  op: number;
  signer: Identity;
  epoch: number;
  keyCommit: Uint8Array;
  subject?: Uint8Array;
  role?: number;
  /** `H(bundle)` of the subject, for GENESIS and ADD. */
  bundleHash?: Uint8Array;
  createdAt?: number;
}

/** A signed membership log entry, SPEC.md §6.1. */
export async function buildEntry(fields: EntryFields): Promise<Bytes> {
  const body = cat(
    Uint8Array.of(1, 3),
    fields.room,
    u32(fields.seq),
    fields.prevHash,
    Uint8Array.of(fields.op),
    fields.signer.pub,
    u64(fields.createdAt ?? Date.now()),
    u32(fields.epoch),
    fields.keyCommit,
    fields.subject ?? ZERO32,
    Uint8Array.of(fields.role ?? 0),
    fields.bundleHash ?? ZERO32,
  );
  return cat(body, await fields.signer.sign(body));
}

/** A wrap record, SPEC.md §5.3. The server cannot tell real key material from random bytes. */
export const buildWrap = (recipient: Uint8Array, keyEpoch: number): Bytes =>
  cat(recipient, u32(keyEpoch), randomBytes(92));

export interface EnvelopeOptions {
  /** The key named in the header, if different from the signer. */
  claimedSender?: Uint8Array;
  ciphertextBytes?: number;
  version?: number;
  type?: number;
  /** Hash of the newest log entry the sender has seen; the server requires its own head. */
  logHead?: Uint8Array;
  sentAt?: number;
}

/** A signed message envelope, SPEC.md §4.1, with random bytes for ciphertext. */
export async function buildEnvelope(
  room: Uint8Array,
  epoch: number,
  signer: Identity,
  options: EnvelopeOptions = {},
): Promise<Bytes> {
  const body = cat(
    Uint8Array.of(options.version ?? 1, options.type ?? 1),
    room,
    u32(epoch),
    options.claimedSender ?? signer.pub,
    u64(options.sentAt ?? Date.now()),
    options.logHead ?? ZERO32,
    randomBytes(12),
    randomBytes(options.ciphertextBytes ?? 80),
  );
  return cat(body, await signer.sign(body));
}

export const sha256 = async (bytes: Uint8Array): Promise<Bytes> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

// -------------------------------------------------------------------- client

/** A WebSocket client that records every frame and hands them out in order. */
export class Client {
  /** Every frame ever received, for asserting on what a socket was shown. */
  readonly received: Frame[] = [];
  private queue: Frame[] = [];
  private waiters: ((frame: Frame) => void)[] = [];

  constructor(readonly ws: WebSocket) {
    ws.addEventListener("message", (event) => this.push(JSON.parse(event.data as string) as Frame));
    ws.addEventListener("close", (event) => this.push({ t: "close", code: event.code }));
    ws.accept();
  }

  private push(frame: Frame): void {
    this.received.push(frame);
    const waiter = this.waiters.shift();
    if (waiter) waiter(frame);
    else this.queue.push(frame);
  }

  next(): Promise<Frame> {
    const queued = this.queue.shift();
    if (queued) return Promise.resolve(queued);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no frame within 2s")), 2000);
      this.waiters.push((frame) => {
        clearTimeout(timer);
        resolve(frame);
      });
    });
  }

  post(frame: Frame | string): void {
    this.ws.send(typeof frame === "string" ? frame : JSON.stringify(frame));
  }

  /** Sends one envelope and returns the server's reply (`ack` or `error`). */
  async sendEnvelope(bytes: Uint8Array, cid = "c"): Promise<Frame> {
    this.post({ t: "send", cid, env: b64(bytes) });
    return this.next();
  }

  /** Appends a log entry and returns the server's reply (`appended` or `error`). */
  async append(entry: Uint8Array, wraps: Uint8Array[] = [], bundle?: Uint8Array, cid = "a"): Promise<Frame> {
    this.post({ t: "append", cid, entry: b64(entry), wraps: wraps.map(b64), bundle: bundle && b64(bundle) });
    return this.next();
  }

  /** Runs a sync and returns the replayed frames and the closing frame. */
  async sync(options: { msg_after?: number; log_after?: number; limit?: number } = {}) {
    this.post({ t: "sync", ...options });
    const logs: Frame[] = [];
    const msgs: Frame[] = [];
    for (;;) {
      const frame = await this.next();
      if (frame.t === "log") logs.push(frame);
      else if (frame.t === "msg") msgs.push(frame);
      else return { logs, msgs, synced: frame };
    }
  }
}

/** Opens a socket and returns it with the server's challenge already read. */
export async function open(room: RoomRef | string): Promise<{ client: Client; nonce: Bytes }> {
  const id = typeof room === "string" ? room : room.id;
  const response = await exports.default.fetch(`https://${HOST}/room/${id}/ws`, {
    headers: { Upgrade: "websocket" },
  });
  expect(response.status).toBe(101);
  const client = new Client(response.webSocket!);
  const challenge = await client.next();
  expect(challenge.t).toBe("challenge");
  return { client, nonce: unb64(challenge.nonce) };
}

/** Connects and authenticates. `reply` is `ready`, or `close` with the code. */
export async function login(room: RoomRef, who: Identity, create = true): Promise<{ client: Client; reply: Frame }> {
  const { client, nonce } = await open(room);
  // `create` is what a client sends when it is willing to found the room; it is ignored once the room exists.
  client.post({ t: "auth", pub: who.id, sig: b64(await who.sign(authBody(nonce, room.bytes, who.pub, HOST, create))), create });
  return { client, reply: await client.next() };
}

/** Connects as someone who must be admitted. */
export async function join(room: RoomRef, who: Identity): Promise<Client> {
  const { client, reply } = await login(room, who);
  expect(reply.t).toBe("ready");
  return client;
}

// ----------------------------------------------------------------- the chain

/**
 * The client's view of a room's membership log. Builds entries that extend
 * the head, with a wrap for every member the entry leaves in the room.
 */
export class Chain {
  seq = -1;
  hash: Bytes = new Uint8Array(32);
  epoch = 0;
  keyCommit: Bytes = new Uint8Array(32);
  members = new Map<string, Identity>();

  constructor(readonly room: RoomRef) {}

  /** Builds the next entry without recording it. Override fields to make it invalid. */
  async build(
    op: number,
    signer: Identity,
    options: { subject?: Identity; role?: number; override?: Partial<EntryFields> } = {},
  ): Promise<{ entry: Bytes; wraps: Bytes[]; bundle?: Bytes; commit: () => Promise<void> }> {
    const rotates = op === OP.GENESIS || op === OP.ADD || op === OP.REMOVE || op === OP.REKEY;
    const epoch = rotates ? this.epoch + 1 : this.epoch;
    const keyCommit = rotates ? randomBytes(32) : this.keyCommit;
    const subject = op === OP.GENESIS || op === OP.LEAVE ? signer : options.subject;
    const role = op === OP.GENESIS ? 2 : (options.role ?? 0);

    const after = new Map(this.members);
    if ((op === OP.GENESIS || op === OP.ADD) && subject) after.set(subject.id, subject);
    if ((op === OP.REMOVE || op === OP.LEAVE) && subject) after.delete(subject.id);

    const bundle = op === OP.GENESIS || op === OP.ADD ? subject?.bundle : undefined;
    const entry = await buildEntry({
      room: this.room.bytes,
      seq: this.seq + 1,
      prevHash: this.hash,
      op,
      signer,
      epoch,
      keyCommit,
      subject: subject?.pub,
      role,
      bundleHash: bundle && (await sha256(bundle)),
      ...options.override,
    });
    const wraps = rotates ? [...after.values()].map((member) => buildWrap(member.pub, epoch)) : [];
    const commit = async () => {
      this.seq += 1;
      this.hash = await sha256(entry);
      this.epoch = epoch;
      this.keyCommit = keyCommit;
      this.members = after;
    };
    return { entry, wraps, bundle, commit };
  }

  /** Builds the next entry, appends it through `via`, and records it. */
  async append(
    via: Client,
    op: number,
    signer: Identity,
    options: { subject?: Identity; role?: number } = {},
  ): Promise<Frame> {
    const { entry, wraps, bundle, commit } = await this.build(op, signer, options);
    const reply = await via.append(entry, wraps, bundle);
    expect(reply).toMatchObject({ t: "appended", seq: this.seq + 1 });
    await commit();
    return reply;
  }
}

export interface Fixture {
  room: RoomRef;
  chain: Chain;
  /** Identities in the order they joined; `people[0]` is the creator and an admin. */
  people: Identity[];
  /** One connected socket per identity, in the same order. */
  clients: Client[];
}

/**
 * A room with `size` members. The creator is an admin; the rest have the
 * given roles (default: plain member). Everyone is connected with no unread
 * frames.
 */
export async function roomWith(size: number, roles: number[] = []): Promise<Fixture> {
  const room = newRoom();
  const chain = new Chain(room);
  const people = await Promise.all(Array.from({ length: size }, newIdentity));
  const creator = await join(room, people[0]);
  await chain.append(creator, OP.GENESIS, people[0]);
  for (let i = 1; i < size; i++) {
    await chain.append(creator, OP.ADD, people[0], { subject: people[i], role: roles[i - 1] ?? 1 });
  }
  const clients = [creator];
  for (let i = 1; i < size; i++) clients.push(await join(room, people[i]));
  return { room, chain, people, clients };
}

/** Lets frames already in flight arrive before asserting that none did. */
export const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));
