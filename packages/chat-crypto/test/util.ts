import { readFileSync } from "node:fs";
import { expect } from "vitest";
import {
  type Bytes,
  type CryptoErrorCode,
  type Identity,
  type LogState,
  type RoomKey,
  type VerifiedKeyBundle,
  CryptoError,
  buildKeyBundle,
  emptyLog,
  generateIdentity,
  importIdentity,
  prepareEntry,
  randomBytes,
  verifyKeyBundle,
  b64u,
  Op,
} from "../src/index.js";
import type { Vectors } from "./vectors-node.ts";

export const vectors: Vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

export const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
export const unhex = (text: string): Bytes => new Uint8Array(Buffer.from(text, "hex"));

/** Asserts that `promise` rejects with a CryptoError carrying `code`. */
export async function rejectsWith(promise: Promise<unknown> | (() => unknown), code: CryptoErrorCode): Promise<void> {
  let error: unknown;
  try {
    await (typeof promise === "function" ? promise() : promise);
  } catch (e) {
    error = e;
  }
  expect(error, `expected CryptoError ${code}`).toBeInstanceOf(CryptoError);
  expect((error as CryptoError).code).toBe(code);
}

export function identityFromVectors(who: "alice" | "bob"): Promise<Identity> {
  const v = vectors[who];
  return importIdentity({ ed25519Seed: unhex(v.ed25519_seed), x25519: [unhex(v.x25519_priv)] });
}

/** A person: identity plus their verified bundle. */
export interface Person {
  identity: Identity;
  bundle: VerifiedKeyBundle;
}

export async function newPerson(): Promise<Person> {
  const { identity } = await generateIdentity();
  const bundle = await verifyKeyBundle(await buildKeyBundle(identity), { expected: identity.ed25519Pub });
  return { identity, bundle };
}

/** A room and the people in it, built through prepareEntry. */
export class TestRoom {
  state: LogState;
  entries: Bytes[] = [];
  keys = new Map<number, RoomKey>();
  bundles = new Map<string, VerifiedKeyBundle>();

  constructor(readonly roomId: Bytes = randomBytes(16)) {
    this.state = emptyLog(roomId);
  }

  know(...people: Person[]): void {
    for (const p of people) this.bundles.set(b64u(p.identity.ed25519Pub), p.bundle);
  }

  async append(signer: Person, op: number, options: { subject?: Person; role?: number; history?: RoomKey[] } = {}) {
    this.know(signer);
    if (options.subject) this.know(options.subject);
    const prepared = await prepareEntry(this.state, signer.identity, {
      op,
      subject: options.subject?.identity.ed25519Pub,
      role: options.role,
      bundleFor: (pub) => this.bundles.get(b64u(pub)),
      history: options.history,
    });
    this.state = prepared.state;
    this.entries.push(prepared.entry);
    if (prepared.roomKey) this.keys.set(prepared.roomKey.epoch, prepared.roomKey);
    return prepared;
  }

  /** GENESIS by `admin`, then ADD each of `members` as a plain member. */
  static async with(admin: Person, ...members: Person[]): Promise<TestRoom> {
    const room = new TestRoom();
    await room.append(admin, Op.GENESIS);
    for (const m of members) await room.append(admin, Op.ADD, { subject: m, role: 1 });
    return room;
  }
}
