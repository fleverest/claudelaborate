/**
 * Tools for modelling a dishonest server and a removed member who works with
 * it: a dump of everything the Room Durable Object stores, a fake server that
 * serves such a dump to a session (with every wrap record attached, whoever
 * it is addressed to), and a brute-force decryptor that tries every key a
 * party holds against wraps and envelopes directly, below the session layer.
 */
import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import {
  b64u,
  buildKeyBundle,
  concat,
  generateIdentity,
  type Identity,
  type IdentitySecret,
  Op,
  parseEntry,
  parseKeyBundle,
  peekEnvelope,
  parseWrapRecord,
  decodePayload,
} from "chat-crypto";
import type { SocketFactory, SocketLike } from "../../src/index.js";
import type { Frame } from "./harness";

// ------------------------------------------------------------ people

export interface SecretPerson {
  name: string;
  identity: Identity;
  bundle: Uint8Array;
  /** The private key bytes: what a member who turns hostile holds besides its session state. */
  secret: IdentitySecret;
}

export async function secretPerson(name: string): Promise<SecretPerson> {
  const { identity, secret } = await generateIdentity();
  return { name, identity, bundle: await buildKeyBundle(identity), secret };
}

// --------------------------------------------------------- server dump

export interface WrapRow {
  logSeq: number;
  recipient: Uint8Array;
  keyEpoch: number;
  wrap: Uint8Array;
}

export interface RoomDump {
  log: { seq: number; entry: Uint8Array }[];
  wraps: WrapRow[];
  bundles: Map<string, Uint8Array>;
  messages: { seq: number; at: number; env: Uint8Array }[];
}

/** Reads every row the Room Durable Object holds for `roomId`: what a dishonest operator has. */
export async function dumpRoom(roomId: string): Promise<RoomDump> {
  const stub = env.ROOM.get(env.ROOM.idFromName(roomId));
  return runInDurableObject(stub, (_room, state) => {
    const sql = state.storage.sql;
    const bytes = (value: unknown) => new Uint8Array(value as ArrayBuffer).slice();
    return {
      log: sql
        .exec<{ seq: number; entry: ArrayBuffer }>("SELECT seq, entry FROM log ORDER BY seq")
        .toArray()
        .map((r) => ({ seq: r.seq, entry: bytes(r.entry) })),
      wraps: sql
        .exec<{ log_seq: number; recipient: ArrayBuffer; key_epoch: number; wrap: ArrayBuffer }>(
          "SELECT log_seq, recipient, key_epoch, wrap FROM wraps ORDER BY log_seq, key_epoch",
        )
        .toArray()
        .map((r) => ({ logSeq: r.log_seq, recipient: bytes(r.recipient), keyEpoch: r.key_epoch, wrap: bytes(r.wrap) })),
      bundles: new Map(
        sql
          .exec<{ pub: ArrayBuffer; bundle: ArrayBuffer }>("SELECT pub, bundle FROM bundles")
          .toArray()
          .map((r) => [b64u(bytes(r.pub)), bytes(r.bundle)] as const),
      ),
      messages: sql
        .exec<{ seq: number; received_at: number; envelope: ArrayBuffer }>("SELECT seq, received_at, envelope FROM messages ORDER BY seq")
        .toArray()
        .map((r) => ({ seq: r.seq, at: r.received_at, env: bytes(r.envelope) })),
    };
  });
}

// --------------------------------------------------------- fake server

export interface FakeServerOptions {
  /** Serve log entries only up to this seq (inclusive): withhold the rest. Default: all. */
  logUpTo?: number;
  /** Attach these wrap records to every log frame. Default: every wrap of that entry, for every recipient. */
  wrapsFor?: (seq: number) => Uint8Array[];
  /** Frames to push after the first complete `synced` (log frames are given as seq numbers from the dump). */
  pushLogAfterSync?: number[];
  /** Messages to push live after the first `synced`. */
  pushAfterSync?: { seq: number; at: number; env: Uint8Array }[];
}

/**
 * A server that admits anyone and serves `dump`: every log entry (or a
 * prefix), with all wrap records attached regardless of recipient, the
 * current bundles, and every stored message. It refuses all writes.
 */
export function fakeServer(dump: RoomDump, options: FakeServerOptions = {}): { factory: SocketFactory; sent: Frame[] } {
  const sent: Frame[] = [];
  const logUpTo = options.logUpTo ?? (dump.log.at(-1)?.seq ?? -1);
  const log = dump.log.filter((row) => row.seq <= logUpTo);
  const wrapsFor = options.wrapsFor ?? ((seq: number) => dump.wraps.filter((w) => w.logSeq === seq).map((w) => w.wrap));
  const msgHead = dump.messages.at(-1)?.seq ?? 0;

  const factory: SocketFactory = () => {
    const listeners = new Map<string, ((event: any) => void)[]>();
    let pushed = false;
    const emit = (frame: Frame) => {
      for (const listener of listeners.get("message") ?? []) listener({ data: JSON.stringify(frame) });
    };
    const later = (fn: () => void) => setTimeout(fn, 0);
    const socket: SocketLike = {
      addEventListener(type, listener) {
        listeners.set(type, [...(listeners.get(type) ?? []), listener]);
      },
      close() {
        // nothing to do
      },
      send(data) {
        const frame = JSON.parse(data) as Frame;
        sent.push(frame);
        later(() => {
          if (frame.t === "auth") {
            emit({ t: "ready", epoch: 0, rekey_pending: false, log_head: logUpTo, log_hash: "", msg_head: msgHead });
          } else if (frame.t === "sync") {
            // A replay is marked with the request's id, as the real server does.
            const mark = frame.id === undefined ? {} : { sync: frame.id };
            const after = typeof frame.log_after === "number" ? frame.log_after : -1;
            for (const row of log.filter((r) => r.seq > after)) {
              const entry = parseEntry(row.entry);
              const out: Frame = { t: "log", seq: row.seq, entry: b64u(row.entry), wraps: wrapsFor(row.seq).map(b64u) };
              const bundle = dump.bundles.get(b64u(entry.subject));
              if ((entry.op === Op.GENESIS || entry.op === Op.ADD) && bundle) out.bundle = b64u(bundle);
              emit({ ...out, ...mark });
            }
            const msgAfter = typeof frame.msg_after === "number" ? frame.msg_after : 0;
            const limit = typeof frame.limit === "number" ? frame.limit : 200;
            const page = dump.messages.filter((m) => m.seq > msgAfter).slice(0, limit);
            for (const m of page) emit({ t: "msg", seq: m.seq, at: m.at, env: b64u(m.env), ...mark });
            const more = dump.messages.some((m) => m.seq > (page.at(-1)?.seq ?? msgAfter)) && limit > 0;
            emit({ t: "synced", log_head: logUpTo, msg_head: msgHead, msg_through: page.at(-1)?.seq ?? msgAfter, more, ...mark });
            if (!pushed && !more) {
              pushed = true;
              // Synchronously after `synced`: these arrive before the session has gone live.
              for (const seq of options.pushLogAfterSync ?? []) {
                const row = dump.log.find((r) => r.seq === seq)!;
                emit({ t: "log", seq, entry: b64u(row.entry), wraps: [] });
              }
              if (options.pushAfterSync) later(() => options.pushAfterSync!.forEach((m) => emit({ t: "msg", seq: m.seq, at: m.at, env: b64u(m.env) })));
            }
          } else if (frame.t === "ping") {
            emit({ t: "pong" });
          } else if (typeof frame.cid === "string") {
            emit({ t: "error", code: "bad_frame", message: "this server is read-only", cid: frame.cid });
          }
        });
      },
    };
    later(() => emit({ t: "challenge", nonce: b64u(crypto.getRandomValues(new Uint8Array(32))) }));
    return socket;
  };
  return { factory, sent };
}

// ------------------------------------------------------ brute force

const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const enc = (s: string) => new TextEncoder().encode(s);
const u32 = (n: number) => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
};
const uniq = (list: Uint8Array[]): Uint8Array[] => [...new Map(list.map((x) => [b64u(x), x])).values()];

async function hkdfBits(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, 256));
}

async function gcmOpen(keyBytes: Uint8Array, iv: Uint8Array, aad: Uint8Array, data: Uint8Array): Promise<Uint8Array | null> {
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, data));
  } catch {
    return null;
  }
}

export interface BruteForceInput {
  roomId: Uint8Array;
  /** X25519 private keys, 32 raw bytes each (current and earlier). */
  x25519Private: Uint8Array[];
  /** The party's own Ed25519 public key. */
  ownPub: Uint8Array;
  /** Raw room keys the party holds, any epoch. */
  roomKeys: { epoch: number; raw: Uint8Array }[];
  /** Wrap records to attack (for example every wrap the server holds). */
  wraps: Uint8Array[];
  /** Envelopes to attack. */
  envelopes: Uint8Array[];
  /** Every Ed25519 key that appears in the room (candidate signers, senders and AAD recipients). */
  identities: Uint8Array[];
  /** Every X25519 public key that appears in the room's bundles. */
  x25519Pubs: Uint8Array[];
  /** Epochs to try when deriving message keys. */
  epochs: number[];
}

export interface BruteForceResult {
  /** Decryption attempts made. */
  attempts: number;
  /** Room keys recovered from wraps (raw bytes, by claimed epoch). */
  recoveredKeys: { epoch: number; raw: Uint8Array }[];
  /** Bodies of envelopes that decrypted (and parsed), by envelope index. */
  plaintexts: { index: number; text: string }[];
}

/**
 * Tries, directly with WebCrypto, every combination of what a party holds:
 * each X25519 private key against each wrap's ephemeral key, with every
 * plausible HKDF salt (each X25519 key in the room) and every plausible AAD
 * (each identity as recipient and as signer); then every room key it holds
 * or recovered, under every epoch and sender, against every envelope.
 * Nothing here checks recipients, signatures or membership: it only asks
 * whether the bytes decrypt.
 */
export async function bruteForce(input: BruteForceInput): Promise<BruteForceResult> {
  let attempts = 0;
  const recovered: { epoch: number; raw: Uint8Array }[] = [];
  const privs = await Promise.all(
    input.x25519Private.map((raw) => crypto.subtle.importKey("pkcs8", concat(PKCS8_X25519, raw), "X25519", false, ["deriveBits"])),
  );
  const identities = uniq([...input.identities, input.ownPub]);
  const xPubs = uniq(input.x25519Pubs);
  for (const wrapBytes of input.wraps) {
    const wrap = parseWrapRecord(wrapBytes);
    for (const priv of privs) {
      let shared: Uint8Array;
      try {
        const pub = await crypto.subtle.importKey("raw", wrap.ephPub, "X25519", false, []);
        const algorithm = { name: "X25519", public: pub } as unknown as Parameters<SubtleCrypto["deriveBits"]>[0];
        shared = new Uint8Array(await crypto.subtle.deriveBits(algorithm, priv, 256));
      } catch {
        continue;
      }
      for (const xPub of xPubs) {
        const wrapKey = await hkdfBits(shared, concat(wrap.ephPub, xPub), enc("claudelaborate/v1/wrap"));
        for (const recipient of uniq([wrap.recipient, ...identities])) {
          for (const signer of identities) {
            attempts++;
            const aad = concat(input.roomId, u32(wrap.keyEpoch), recipient, signer);
            const raw = await gcmOpen(wrapKey, wrap.nonce, aad, wrap.ciphertext);
            if (raw) recovered.push({ epoch: wrap.keyEpoch, raw });
          }
        }
      }
    }
  }

  const keys = [...input.roomKeys, ...recovered];
  const plaintexts: { index: number; text: string }[] = [];
  for (const [index, envelope] of input.envelopes.entries()) {
    const header = peekEnvelope(envelope);
    const aad = envelope.slice(0, 106);
    const ciphertext = envelope.slice(106, envelope.length - 64);
    let opened = false;
    for (const key of keys) {
      for (const epoch of new Set([header.epoch, key.epoch, ...input.epochs])) {
        for (const sender of uniq([header.sender, ...identities])) {
          attempts++;
          const msgKey = await hkdfBits(key.raw, concat(input.roomId, u32(epoch)), concat(enc("claudelaborate/v1/msg"), sender));
          const payload = await gcmOpen(msgKey, header.nonce, aad, ciphertext);
          if (payload && !opened) {
            opened = true;
            plaintexts.push({ index, text: new TextDecoder().decode(decodePayload(payload).body) });
          }
        }
      }
    }
  }
  return { attempts, recoveredKeys: recovered, plaintexts };
}

/** The Ed25519 and X25519 public keys that appear in a dump (log signers and subjects, bundles). */
export function keysInDump(dump: RoomDump, extraBundles: Uint8Array[] = []): { identities: Uint8Array[]; x25519Pubs: Uint8Array[] } {
  const identities: Uint8Array[] = [];
  for (const row of dump.log) {
    const entry = parseEntry(row.entry);
    identities.push(entry.signer);
    if (entry.subject.some((b) => b !== 0)) identities.push(entry.subject);
  }
  const x25519Pubs = [...dump.bundles.values(), ...extraBundles].map((bundle) => parseKeyBundle(bundle).x25519Pub);
  return { identities: uniq(identities), x25519Pubs: uniq(x25519Pubs) };
}

