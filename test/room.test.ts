import { evictDurableObject, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import type { SocketState } from "../src/room";
import {
  authBody,
  b64,
  buildEnvelope,
  buildWrap,
  cat,
  Chain,
  type Client,
  type Fixture,
  type Frame,
  HOST,
  type Identity,
  join,
  login,
  newIdentity,
  newRoom,
  OP,
  open,
  randomBytes,
  type RoomRef,
  roomWith,
  settle,
  sha256,
  stubFor,
  unb64,
} from "./helpers";

const get = (path: string): Promise<Response> => exports.default.fetch(`https://${HOST}${path}`);
const CLOSED = (code: number): Frame => ({ t: "close", code });

/** Runs a query inside the room's Durable Object. */
const query = <T extends Record<string, SqlStorageValue>>(room: RoomRef, sql: string, ...args: unknown[]): Promise<T[]> =>
  runInDurableObject(stubFor(room), (_room, state) => state.storage.sql.exec<T>(sql, ...args).toArray());

const count = async (room: RoomRef, table: string): Promise<number> =>
  (await query<{ n: number }>(room, `SELECT COUNT(*) AS n FROM ${table}`))[0].n;

/** The room's tables; empty until some key has created the room. */
const tables = async (room: RoomRef): Promise<string[]> =>
  (
    await query<{ name: string }>(
      room,
      "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )
  ).map((row) => row.name);

const attachments = (room: RoomRef): Promise<SocketState[]> =>
  runInDurableObject(stubFor(room), (_room, state) =>
    state.getWebSockets().map((ws) => ws.deserializeAttachment() as SocketState),
  );

/** A valid envelope from `who` in the fixture's current epoch. */
const envelopeFrom = (fx: Fixture, who: Identity) => buildEnvelope(fx.room.bytes, fx.chain.epoch, who, { logHead: fx.chain.hash });

describe("routing", () => {
  it("answers the health check with the room ID", async () => {
    const room = newRoom();
    const response = await get(`/room/${room.id}/health`);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ ok: true, room_id: room.id });
  });

  it.each([
    ["too short", "abc"],
    ["17 bytes", b64(randomBytes(17))],
    ["not base64url", "!".repeat(22)],
    ["a non-canonical spelling of 16 bytes", `${b64(randomBytes(16)).slice(0, 21)}B`],
  ])("refuses a room ID that is %s", async (_label, id) => {
    expect((await get(`/room/${id}/health`)).status).toBe(400);
  });

  it("refuses /ws without an upgrade header", async () => {
    expect((await get(`/room/${newRoom().id}/ws`)).status).toBe(426);
  });

  it("has no HTTP route that returns room data", async () => {
    const fx = await roomWith(1);
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]));
    for (const path of ["messages", "log", "members", "wraps", "keys", ""]) {
      expect((await get(`/room/${fx.room.id}/${path}`)).status).toBe(404);
    }
    expect((await get("/nope")).status).toBe(404);
  });
});

describe("schema", () => {
  it("creates every table when a key creates the room, and nothing before", async () => {
    const room = newRoom();
    const alice = await newIdentity();
    // None of these is a creation: a health check, an unauthenticated socket, a failed join.
    await get(`/room/${room.id}/health`);
    await open(room);
    expect((await login(room, alice, false)).reply).toEqual(CLOSED(4404));
    expect(await tables(room)).toEqual([]);

    expect((await login(room, alice)).reply.t).toBe("ready");
    expect(await tables(room)).toEqual(["bundles", "join_requests", "log", "members", "messages", "meta", "wraps"]);
  });
});

describe("handshake", () => {
  it("opens with a fresh 32-byte nonce", async () => {
    const room = newRoom();
    const first = await open(room);
    const second = await open(room);
    expect(first.nonce).toHaveLength(32);
    expect(b64(first.nonce)).not.toBe(b64(second.nonce));
  });

  it("makes the first key to connect the room's creator", async () => {
    const room = newRoom();
    const alice = await newIdentity();
    const { reply } = await login(room, alice);
    expect(reply).toEqual({ t: "ready", epoch: 0, rekey_pending: false, log_head: null, log_hash: null, msg_head: 0 });
    const [row] = await query<{ value: ArrayBuffer }>(room, "SELECT value FROM meta WHERE key = 'creator'");
    expect(b64(new Uint8Array(row.value))).toBe(alice.id);
  });

  it("does not let a key that only meant to join claim an empty room", async () => {
    const room = newRoom();
    const [alice, bob] = [await newIdentity(), await newIdentity()];
    expect((await login(room, bob, false)).reply).toEqual(CLOSED(4404));
    expect(await tables(room)).toEqual([]);
    expect((await login(room, alice)).reply.t).toBe("ready"); // the real creator is not locked out
    expect((await login(room, bob, false)).reply).toEqual(CLOSED(4403));
  });

  it("refuses every other key until the creator has written GENESIS, and after", async () => {
    const room = newRoom();
    const [alice, bob] = [await newIdentity(), await newIdentity()];
    const creator = await join(room, alice);
    expect((await login(room, bob)).reply).toEqual(CLOSED(4403));
    await new Chain(room).append(creator, OP.GENESIS, alice);
    expect((await login(room, bob)).reply).toEqual(CLOSED(4403));
    expect((await login(room, alice)).reply.t).toBe("ready"); // the creator can reconnect
  });

  describe("rejects with 4401", () => {
    type Attempt = (ctx: { nonce: Uint8Array; room: RoomRef; alice: Identity; mallory: Identity }) => Promise<Frame>;
    const sigOver = async (who: Identity, body: Uint8Array) => b64(await who.sign(body));
    const cases: [string, Attempt][] = [
      [
        "a signature made by a different key",
        async ({ nonce, room, alice, mallory }) => ({
          pub: alice.id,
          sig: await sigOver(mallory, authBody(nonce, room.bytes, alice.pub)),
        }),
      ],
      [
        "a signature over a different room ID",
        async ({ nonce, alice }) => ({
          pub: alice.id,
          sig: await sigOver(alice, authBody(nonce, newRoom().bytes, alice.pub)),
        }),
      ],
      [
        "a signature over a different host",
        async ({ nonce, room, alice }) => ({
          pub: alice.id,
          sig: await sigOver(alice, authBody(nonce, room.bytes, alice.pub, "evil.example")),
        }),
      ],
      [
        "a signature over a different nonce",
        async ({ room, alice }) => ({
          pub: alice.id,
          sig: await sigOver(alice, authBody(randomBytes(32), room.bytes, alice.pub)),
        }),
      ],
      [
        "a signature without the spec's context prefix",
        async ({ nonce, room, alice }) => {
          const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
          const pub = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
          const raw = await crypto.subtle.sign("Ed25519", pair.privateKey, authBody(nonce, room.bytes, pub));
          void alice;
          return { pub: b64(pub), sig: b64(new Uint8Array(raw)) };
        },
      ],
      ["a public key of the wrong length", async ({ alice }) => ({ pub: b64(alice.pub.slice(0, 31)), sig: b64(randomBytes(64)) })],
      ["a signature of the wrong length", async ({ alice }) => ({ pub: alice.id, sig: b64(randomBytes(63)) })],
      ["missing fields", async () => ({})],
      ["fields of the wrong type", async () => ({ pub: 1, sig: ["x"] })],
    ];

    it.each(cases)("%s", async (_label, attempt) => {
      const room = newRoom();
      const [alice, mallory] = [await newIdentity(), await newIdentity()];
      const { client, nonce } = await open(room);
      client.post({ t: "auth", ...(await attempt({ nonce, room, alice, mallory })) });
      expect(await client.next()).toEqual(CLOSED(4401));
      // A failed attempt claims nothing and stores nothing: the room is still free for its real creator.
      expect(await tables(room)).toEqual([]);
    });
  });

  it("rejects a replay of a signature captured from an earlier connection", async () => {
    const fx = await roomWith(1);
    const alice = fx.people[0];
    const first = await open(fx.room);
    const captured = { t: "auth", pub: alice.id, sig: b64(await alice.sign(authBody(first.nonce, fx.room.bytes, alice.pub))) };
    first.client.post(captured);
    expect((await first.client.next()).t).toBe("ready");

    const second = await open(fx.room);
    second.client.post(captured);
    expect(await second.client.next()).toEqual(CLOSED(4401));
  });

  it.each([
    ["send", { t: "send", cid: "x", env: "AAAA" }],
    ["sync", { t: "sync", msg_after: 0 }],
    ["append", { t: "append", cid: "x", entry: "AAAA" }],
    ["an unknown frame", { t: "hello" }],
    ["text that is not JSON", "hello"],
  ])("closes a socket that sends %s before authenticating", async (_label, frame) => {
    const fx = await roomWith(1);
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]));
    const { client } = await open(fx.room);
    client.post(frame);
    expect(await client.next()).toEqual(CLOSED(4401));
    expect(client.received).toHaveLength(2); // the challenge and the close
  });

  it("closes a socket that does not authenticate in time, and leaves others alone", async () => {
    const fx = await roomWith(1);
    const { client: slow } = await open(fx.room);
    await runInDurableObject(stubFor(fx.room), (_room, state) => {
      for (const ws of state.getWebSockets()) {
        const attachment = ws.deserializeAttachment() as SocketState;
        if (attachment.phase === "pending") {
          ws.serializeAttachment({ ...attachment, issued_at: attachment.issued_at - 11_000 });
        }
      }
    });
    expect(await runDurableObjectAlarm(stubFor(fx.room))).toBe(true);
    expect(await slow.next()).toEqual(CLOSED(4408));
    expect(await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]))).toMatchObject({ t: "ack" });
  });
});

describe("membership", () => {
  it("creates the room from the creator's GENESIS entry", async () => {
    const room = newRoom();
    const alice = await newIdentity();
    const chain = new Chain(room);
    const client = await join(room, alice);
    const { entry, wraps, bundle } = await chain.build(OP.GENESIS, alice);
    const reply = await client.append(entry, wraps, bundle);
    expect(reply).toEqual({ t: "appended", cid: "a", seq: 0, hash: b64(await sha256(entry)) });

    const { reply: ready } = await login(room, alice);
    expect(ready).toEqual({
      t: "ready",
      epoch: 1,
      rekey_pending: false,
      log_head: 0,
      log_hash: b64(await sha256(entry)),
      msg_head: 0,
    });
  });

  it("stores members and their wrapped keys in SQLite", async () => {
    const fx = await roomWith(3, [1, 2]);
    const members = await query<{ pub: ArrayBuffer; role: number; added_seq: number }>(
      fx.room,
      "SELECT pub, role, added_seq FROM members ORDER BY added_seq",
    );
    expect(members.map((row) => [b64(new Uint8Array(row.pub)), row.role, row.added_seq])).toEqual([
      [fx.people[0].id, 2, 0],
      [fx.people[1].id, 1, 1],
      [fx.people[2].id, 2, 2],
    ]);
    // GENESIS wraps for 1 member, the first ADD for 2, the second for 3.
    const wraps = await query<{ log_seq: number; n: number }>(
      fx.room,
      "SELECT log_seq, COUNT(*) AS n FROM wraps GROUP BY log_seq ORDER BY log_seq",
    );
    expect(wraps).toEqual([
      { log_seq: 0, n: 1 },
      { log_seq: 1, n: 2 },
      { log_seq: 2, n: 3 },
    ]);
  });

  it("lets an added member connect and replay the log with only its own wraps", async () => {
    const fx = await roomWith(3);
    const bob = fx.people[1];
    const { logs, synced } = await fx.clients[1].sync();
    expect(logs.map((frame) => frame.seq)).toEqual([0, 1, 2]);
    expect(synced.log_head).toBe(2);
    expect(logs[0].wraps).toEqual([]); // Bob was not a member at GENESIS
    for (const frame of logs.slice(1)) {
      expect(frame.wraps).toHaveLength(1);
      expect(b64(unb64(frame.wraps[0]).slice(0, 32))).toBe(bob.id);
    }
    expect((await fx.clients[1].sync({ log_after: 1 })).logs.map((frame) => frame.seq)).toEqual([2]);
    // Each entry that added a key carries that key's bundle, so members can wrap for it.
    expect(logs.map((frame) => frame.bundle)).toEqual(fx.people.map((person) => b64(person.bundle)));
  });

  it("relays a new entry to the other members, each with its own wrap", async () => {
    const fx = await roomWith(2);
    const carol = await newIdentity();
    const { entry, wraps, bundle, commit } = await fx.chain.build(OP.ADD, fx.people[0], { subject: carol, role: 1 });
    expect(await fx.clients[0].append(entry, wraps, bundle)).toMatchObject({ t: "appended", seq: 2 });
    await commit();

    const relayed = await fx.clients[1].next();
    expect(relayed).toMatchObject({ t: "log", seq: 2, entry: b64(entry), bundle: b64(carol.bundle) });
    expect(relayed.wraps).toHaveLength(1);
    expect(b64(unb64(relayed.wraps[0]).slice(0, 32))).toBe(fx.people[1].id);
    expect((await login(fx.room, carol)).reply).toMatchObject({ t: "ready", epoch: 3, log_head: 2 });
  });

  it("accepts earlier epochs' keys for a new member on ADD", async () => {
    const fx = await roomWith(2); // epoch 2
    const carol = await newIdentity();
    const { entry, wraps, bundle, commit } = await fx.chain.build(OP.ADD, fx.people[0], { subject: carol, role: 1 });
    const history = [buildWrap(carol.pub, 1), buildWrap(carol.pub, 2)];
    expect(await fx.clients[0].append(entry, [...wraps, ...history], bundle)).toMatchObject({ t: "appended" });
    await commit();
    const { logs } = await (await join(fx.room, carol)).sync({ log_after: 1 });
    expect(logs[0].wraps).toHaveLength(3); // epochs 1, 2 and the new epoch 3
  });

  it("lets admins add and remove, and refuses plain members", async () => {
    const fx = await roomWith(3, [1, 2]); // Bob is a member, Carol an admin
    const [alice, bob, carol] = fx.people;
    const dave = await newIdentity();

    const byBob = await fx.chain.build(OP.ADD, bob, { subject: dave, role: 1 });
    expect(await fx.clients[1].append(byBob.entry, byBob.wraps, byBob.bundle)).toMatchObject({ t: "error", code: "bad_entry" });
    const bobRemoves = await fx.chain.build(OP.REMOVE, bob, { subject: alice });
    expect(await fx.clients[1].append(bobRemoves.entry, bobRemoves.wraps)).toMatchObject({ t: "error", code: "bad_entry" });

    await fx.chain.append(fx.clients[2], OP.ADD, carol, { subject: dave, role: 1 });
    expect((await login(fx.room, dave)).reply.t).toBe("ready");
    await fx.chain.append(fx.clients[2], OP.REMOVE, carol, { subject: dave });
    expect((await login(fx.room, dave)).reply).toEqual(CLOSED(4403));
  });

  it("removes a member: they see the entry, lose the socket, their wraps and their access", async () => {
    const fx = await roomWith(3);
    const [alice, bob] = fx.people;
    const before = fx.clients[1].received.length;
    await fx.chain.append(fx.clients[0], OP.REMOVE, alice, { subject: bob });

    expect(await fx.clients[1].next()).toMatchObject({ t: "log", seq: 3, wraps: [] });
    expect(await fx.clients[1].next()).toEqual(CLOSED(4403));
    expect(await fx.clients[2].next()).toMatchObject({ t: "log", seq: 3 });

    expect(await count(fx.room, "members")).toBe(2);
    expect(await query(fx.room, "SELECT 1 FROM wraps WHERE recipient = ?", bob.pub.buffer)).toEqual([]);
    expect(await query(fx.room, "SELECT 1 FROM bundles WHERE pub = ?", bob.pub.buffer)).toEqual([]);
    const replay = await fx.clients[0].sync();
    expect(replay.logs.map((frame) => frame.bundle)).toEqual([b64(alice.bundle), undefined, b64(fx.people[2].bundle), undefined]);
    expect((await login(fx.room, bob)).reply).toEqual(CLOSED(4403));

    // Nothing sent after the removal reaches the removed member.
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, alice));
    await settle();
    expect(fx.clients[1].received.slice(before).map((frame) => frame.t)).toEqual(["log", "close"]);
  });

  it("blocks sending after a LEAVE until a member rotates the key", async () => {
    const fx = await roomWith(3);
    const [alice, bob, carol] = fx.people;
    const staleEpoch = fx.chain.epoch;

    const left = await fx.chain.build(OP.LEAVE, bob);
    expect(await fx.clients[1].append(left.entry, left.wraps)).toMatchObject({ t: "appended", seq: 3 });
    await left.commit();
    expect(await fx.clients[1].next()).toEqual(CLOSED(4403));
    await fx.clients[0].next(); // the LEAVE entry
    await fx.clients[2].next();

    expect((await login(fx.room, alice)).reply).toMatchObject({ rekey_pending: true, epoch: staleEpoch });
    expect(await fx.clients[0].sendEnvelope(await envelopeFrom(fx, alice))).toMatchObject({ code: "rekey_required" });

    await fx.chain.append(fx.clients[2], OP.REKEY, carol); // any member may rotate
    await fx.clients[0].next();
    expect(fx.chain.epoch).toBe(staleEpoch + 1);
    expect(await fx.clients[0].sendEnvelope(await envelopeFrom(fx, alice))).toMatchObject({ t: "ack", seq: 1 });
    expect((await login(fx.room, alice)).reply).toMatchObject({ rekey_pending: false });
  });

  it("changes roles: a promoted member can add", async () => {
    const fx = await roomWith(2);
    const [alice, bob] = fx.people;
    await fx.chain.append(fx.clients[0], OP.SET_ROLE, alice, { subject: bob, role: 2 });
    await fx.clients[1].next();
    await fx.chain.append(fx.clients[1], OP.ADD, bob, { subject: await newIdentity(), role: 1 });
    expect(await count(fx.room, "members")).toBe(3);
  });

  describe("rejects an entry", () => {
    type Built = { entry: Uint8Array; wraps: Uint8Array[]; bundle?: Uint8Array; via?: number };
    type Case = [label: string, code: string, build: (fx: Fixture, outsider: Identity) => Promise<Built>];
    // Every case starts from a room of Alice (admin) and Bob (member), at epoch 2.
    const cases: Case[] = [
      [
        "that does not extend the head",
        "log_conflict",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { seq: 1 } }),
      ],
      [
        "with the wrong prev_hash",
        "log_conflict",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { prevHash: randomBytes(32) } }),
      ],
      [
        "signed by a key other than the socket's",
        "bad_entry",
        async (fx, x) => ({ ...(await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 })), via: 1 }),
      ],
      [
        "with a broken signature",
        "bad_entry",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          built.entry[200] ^= 1;
          return built;
        },
      ],
      [
        "altered after signing",
        "bad_entry",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          built.entry[163] = 2; // member -> admin
          return built;
        },
      ],
      [
        "for another room",
        "bad_entry",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { room: newRoom().bytes } }),
      ],
      [
        "of the wrong length",
        "bad_entry",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, entry: built.entry.slice(0, 227) };
        },
      ],
      ["with an unknown op", "bad_entry", (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { op: 9 } })],
      ["that is a second GENESIS", "bad_entry", (fx) => fx.chain.build(OP.GENESIS, fx.people[0])],
      ["that adds an existing member", "bad_entry", (fx) => fx.chain.build(OP.ADD, fx.people[0], { subject: fx.people[1], role: 1 })],
      ["that adds the all-zero key", "bad_entry", (fx) => fx.chain.build(OP.ADD, fx.people[0], { role: 1 })],
      ["that adds a member with no role", "bad_entry", (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 0 })],
      ["that adds a member with an unknown role", "bad_entry", (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 3 })],
      ["that removes a non-member", "bad_entry", (fx, x) => fx.chain.build(OP.REMOVE, fx.people[0], { subject: x })],
      ["that removes its own signer", "bad_entry", (fx) => fx.chain.build(OP.REMOVE, fx.people[0], { subject: fx.people[0] })],
      [
        "that adds without advancing the epoch",
        "bad_entry",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { epoch: fx.chain.epoch } }),
      ],
      [
        "that skips an epoch",
        "bad_entry",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { epoch: fx.chain.epoch + 2 } }),
      ],
      [
        "that rotates but reuses the key commitment",
        "bad_entry",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { keyCommit: fx.chain.keyCommit } }),
      ],
      [
        "that rotates but reuses a commitment from an earlier epoch",
        "bad_entry",
        async (fx, x) => {
          const genesis = (await query<{ entry: ArrayBuffer }>(fx.room, "SELECT entry FROM log WHERE seq = 0"))[0];
          const old = new Uint8Array(genesis.entry).slice(99, 131);
          return fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { keyCommit: old } });
        },
      ],
      [
        "that rotates with an all-zero commitment",
        "bad_entry",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { keyCommit: new Uint8Array(32) } }),
      ],
      [
        "that changes a role and the epoch",
        "bad_entry",
        (fx) => fx.chain.build(OP.SET_ROLE, fx.people[0], { subject: fx.people[1], role: 2, override: { epoch: fx.chain.epoch + 1 } }),
      ],
      [
        "that demotes the only admin",
        "bad_entry",
        (fx) => fx.chain.build(OP.SET_ROLE, fx.people[0], { subject: fx.people[0], role: 1 }),
      ],
      ["by which the only admin leaves others behind", "bad_entry", (fx) => fx.chain.build(OP.LEAVE, fx.people[0])],
      [
        "that adds a key without its bundle",
        "bad_bundle",
        async (fx, x) => ({ ...(await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 })), bundle: undefined }),
      ],
      [
        "that adds a key with someone else's bundle",
        "bad_bundle",
        async (fx, x) => ({ ...(await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 })), bundle: fx.people[0].bundle }),
      ],
      [
        "that adds a key with a bundle altered after signing",
        "bad_bundle",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          const forged = x.bundle.slice();
          forged[40] ^= 1; // inside the X25519 key
          return { ...built, bundle: forged };
        },
      ],
      [
        "that removes a member but carries a bundle",
        "bad_bundle",
        async (fx) => ({ ...(await fx.chain.build(OP.REMOVE, fx.people[0], { subject: fx.people[1] })), bundle: fx.people[1].bundle }),
      ],
      [
        "that adds a key with a bundle other than the one it commits to",
        "bad_bundle",
        async (fx, x) => {
          // A second, validly signed bundle of the same identity: what a server would substitute.
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          const body = cat(x.bundle.slice(0, 34), randomBytes(32), x.bundle.slice(66, 74));
          return { ...built, bundle: cat(body, await x.sign(body)) };
        },
      ],
      [
        "that removes a member but carries a bundle hash",
        "bad_entry",
        (fx) => fx.chain.build(OP.REMOVE, fx.people[0], { subject: fx.people[1], override: { bundleHash: randomBytes(32) } }),
      ],
      [
        "dated an hour in the future",
        "clock_skew",
        (fx, x) => fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1, override: { createdAt: Date.now() + 3_600_000 } }),
      ],
      [
        "missing one member's wrap",
        "bad_wraps",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, wraps: built.wraps.slice(1) };
        },
      ],
      [
        "with a wrap for a non-member",
        "bad_wraps",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, wraps: [...built.wraps, buildWrap((await newIdentity()).pub, fx.chain.epoch + 1)] };
        },
      ],
      [
        "with a wrap for the removed member",
        "bad_wraps",
        async (fx) => {
          const built = await fx.chain.build(OP.REMOVE, fx.people[0], { subject: fx.people[1] });
          return { ...built, wraps: [...built.wraps, buildWrap(fx.people[1].pub, fx.chain.epoch + 1)] };
        },
      ],
      [
        "with a repeated wrap",
        "bad_wraps",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, wraps: [...built.wraps, built.wraps[0]] };
        },
      ],
      [
        "whose wraps are for the wrong epoch",
        "bad_wraps",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, wraps: [...fx.people, x].map((member) => buildWrap(member.pub, fx.chain.epoch + 2)) };
        },
      ],
      [
        "that hands earlier keys to an existing member",
        "bad_wraps",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, wraps: [...built.wraps, buildWrap(fx.people[1].pub, 1)] };
        },
      ],
      [
        "that does not rotate but carries wraps",
        "bad_wraps",
        async (fx) => {
          const built = await fx.chain.build(OP.SET_ROLE, fx.people[0], { subject: fx.people[1], role: 2 });
          return { ...built, wraps: [buildWrap(fx.people[1].pub, fx.chain.epoch)] };
        },
      ],
      [
        "with a wrap of the wrong length",
        "bad_wraps",
        async (fx, x) => {
          const built = await fx.chain.build(OP.ADD, fx.people[0], { subject: x, role: 1 });
          return { ...built, wraps: [...built.wraps.slice(1), built.wraps[0].slice(0, 127)] };
        },
      ],
    ];

    it.each(cases)("%s (%s)", async (_label, code, build) => {
      const fx = await roomWith(2);
      const outsider = await newIdentity();
      const { entry, wraps, bundle, via } = await build(fx, outsider);
      const reply = await fx.clients[via ?? 0].append(entry, wraps, bundle);
      expect(reply).toMatchObject({ t: "error", code, cid: "a" });
      if (code === "log_conflict") expect(reply).toMatchObject({ head: 1, hash: b64(fx.chain.hash) });

      // Nothing changed, nothing was relayed, and the outsider is still out.
      expect(await count(fx.room, "log")).toBe(2);
      expect(await count(fx.room, "members")).toBe(2);
      expect(await count(fx.room, "wraps")).toBe(3);
      expect(await count(fx.room, "bundles")).toBe(2);
      expect((await login(fx.room, outsider)).reply).toEqual(CLOSED(4403));
      expect(fx.clients[1 - (via ?? 0)].received.filter((frame) => frame.t === "log")).toEqual([]);
    });
  });
});

describe("messages", () => {
  it("assigns consecutive sequence numbers across senders and relays to everyone else", async () => {
    const fx = await roomWith(3);
    const [alice, bob] = fx.people;
    const first = await envelopeFrom(fx, alice);
    const ack = await fx.clients[0].sendEnvelope(first, "one");
    expect(ack).toMatchObject({ t: "ack", cid: "one", seq: 1 });
    for (const other of [fx.clients[1], fx.clients[2]]) {
      expect(await other.next()).toEqual({ t: "msg", seq: 1, at: ack.at, env: b64(first) });
    }
    expect(await fx.clients[1].sendEnvelope(await envelopeFrom(fx, bob))).toMatchObject({ t: "ack", seq: 2 });
    expect(await fx.clients[0].next()).toMatchObject({ t: "msg", seq: 2 });
    // The sender got an ack for its own message, never a `msg`.
    expect(fx.clients[0].received.filter((frame) => frame.t === "msg")).toHaveLength(1);
  });

  it("stores the envelope exactly, with its sender, epoch and message ID", async () => {
    const fx = await roomWith(1);
    const envelope = await buildEnvelope(fx.room.bytes, fx.chain.epoch, fx.people[0], { logHead: fx.chain.hash, ciphertextBytes: 1040 });
    const { seq } = await fx.clients[0].sendEnvelope(envelope);
    const [row] = await query<{ envelope: ArrayBuffer; msg_id: ArrayBuffer; epoch: number; sender: ArrayBuffer }>(
      fx.room,
      "SELECT envelope, msg_id, epoch, sender FROM messages WHERE seq = ?",
      seq,
    );
    expect(b64(new Uint8Array(row.envelope))).toBe(b64(envelope));
    expect(b64(new Uint8Array(row.sender))).toBe(fx.people[0].id);
    expect(row.epoch).toBe(1);
    expect(b64(new Uint8Array(row.msg_id))).toBe(b64((await sha256(envelope.slice(0, -64))).slice(0, 16)));
  });

  it("accepts an envelope of exactly the maximum size", async () => {
    const fx = await roomWith(1);
    const envelope = await buildEnvelope(fx.room.bytes, 1, fx.people[0], { logHead: fx.chain.hash, ciphertextBytes: 65_536 - 170 });
    expect(envelope).toHaveLength(65_536);
    expect(await fx.clients[0].sendEnvelope(envelope)).toMatchObject({ t: "ack", seq: 1 });
  });

  it("replays history since seq N, paged by limit", async () => {
    const fx = await roomWith(2);
    const sent: Uint8Array[] = [];
    for (let i = 0; i < 5; i++) {
      sent.push(await envelopeFrom(fx, fx.people[0]));
      await fx.clients[0].sendEnvelope(sent[i]);
    }
    const late = await join(fx.room, fx.people[1]);
    const all = await late.sync({ msg_after: 2, log_after: 1 });
    expect(all.msgs.map((msg) => [msg.seq, msg.env])).toEqual([3, 4, 5].map((seq) => [seq, b64(sent[seq - 1])]));
    expect(all.synced).toEqual({ t: "synced", log_head: 1, msg_head: 5, msg_through: 5, more: false });

    const page = await late.sync({ msg_after: 0, log_after: 1, limit: 2 });
    expect(page.msgs.map((msg) => msg.seq)).toEqual([1, 2]);
    expect(page.synced.more).toBe(true);
    expect((await late.sync({ msg_after: 5, log_after: 1 })).msgs).toEqual([]);
    const logOnly = await late.sync({ msg_after: 0, limit: 0 });
    expect([logOnly.logs.length, logOnly.msgs.length, logOnly.synced.more]).toEqual([2, 0, true]);
  });

  describe("rejects", () => {
    type Case = [label: string, code: string, build: (fx: Fixture) => Promise<Uint8Array>];
    // Each case is sent on Alice's socket, in a room of Alice and Bob at epoch 2.
    const cases: Case[] = [
      [
        "an envelope naming another member as sender",
        "sender_mismatch",
        (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, claimedSender: fx.people[1].pub }),
      ],
      ["another member's validly signed envelope", "sender_mismatch", (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[1], { logHead: fx.chain.hash })],
      [
        "an envelope whose ciphertext was altered after signing",
        "bad_signature",
        async (fx) => {
          const envelope = await buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash });
          envelope[120] ^= 1;
          return envelope;
        },
      ],
      [
        "an envelope whose epoch was altered after signing",
        "bad_signature",
        async (fx) => {
          const stale = await buildEnvelope(fx.room.bytes, 1, fx.people[0], { logHead: fx.chain.hash });
          stale[21] = 2;
          return stale;
        },
      ],
      [
        "an envelope naming an older log head",
        "stale_log",
        async (fx) => {
          const genesis = (await query<{ hash: ArrayBuffer }>(fx.room, "SELECT hash FROM log WHERE seq = 0"))[0];
          return buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: new Uint8Array(genesis.hash) });
        },
      ],
      ["an envelope naming a log head the room never had", "stale_log", (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: randomBytes(32) })],
      [
        "an envelope claiming a send time an hour ahead",
        "clock_skew",
        (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, sentAt: Date.now() + 3_600_000 }),
      ],
      [
        "an envelope claiming a send time an hour ago",
        "clock_skew",
        (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, sentAt: Date.now() - 3_600_000 }),
      ],
      ["an envelope for another room", "bad_envelope", (fx) => buildEnvelope(newRoom().bytes, 2, fx.people[0])],
      ["an envelope from a past epoch", "stale_epoch", (fx) => buildEnvelope(fx.room.bytes, 1, fx.people[0], { logHead: fx.chain.hash })],
      ["an envelope from a future epoch", "stale_epoch", (fx) => buildEnvelope(fx.room.bytes, 3, fx.people[0], { logHead: fx.chain.hash })],
      ["an envelope shorter than the minimum", "bad_envelope", (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, ciphertextBytes: 79 })],
      [
        "an envelope over the maximum size",
        "bad_envelope",
        (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, ciphertextBytes: 65_536 - 169 }),
      ],
      ["an unknown version", "bad_envelope", (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, version: 2 })],
      ["a structure of another type", "bad_envelope", (fx) => buildEnvelope(fx.room.bytes, 2, fx.people[0], { logHead: fx.chain.hash, type: 3 })],
    ];

    it.each(cases)("%s (%s)", async (_label, code, build) => {
      const fx = await roomWith(2);
      expect(await fx.clients[0].sendEnvelope(await build(fx), "bad")).toMatchObject({ t: "error", code, cid: "bad" });
      expect(await count(fx.room, "messages")).toBe(0);
      await settle();
      expect(fx.clients[1].received.filter((frame) => frame.t === "msg")).toEqual([]);
    });

    it("the same envelope twice (duplicate)", async () => {
      const fx = await roomWith(2);
      const envelope = await envelopeFrom(fx, fx.people[0]);
      expect(await fx.clients[0].sendEnvelope(envelope)).toMatchObject({ t: "ack", seq: 1 });
      expect(await fx.clients[0].sendEnvelope(envelope)).toMatchObject({ t: "error", code: "duplicate" });
      expect(await count(fx.room, "messages")).toBe(1);
    });

    it("a message before the room exists (no_room)", async () => {
      const room = newRoom();
      const alice = await newIdentity();
      const client = await join(room, alice);
      expect(await client.sendEnvelope(await buildEnvelope(room.bytes, 0, alice))).toMatchObject({ code: "no_room" });
    });

    it.each([
      ["not base64url", "ab+/"],
      ["missing", undefined],
      ["not a string", 42],
    ])("an env that is %s (bad_envelope)", async (_label, envValue) => {
      const fx = await roomWith(1);
      fx.clients[0].post({ t: "send", cid: "x", env: envValue });
      expect(await fx.clients[0].next()).toMatchObject({ t: "error", code: "bad_envelope", cid: "x" });
    });
  });

  it("answers malformed frames from a member with bad_frame and keeps the socket", async () => {
    const fx = await roomWith(1);
    const client = fx.clients[0];
    for (const raw of ["hello", "[]", '{"t":"nope"}', "{}", '{"t":"send","env":"AAAA"}', '{"t":"sync","msg_after":-1}', '{"t":"sync","log_after":1.5}']) {
      client.post(raw);
      expect(await client.next()).toMatchObject({ t: "error", code: "bad_frame" });
    }
    client.ws.send(new Uint8Array([1, 2, 3]));
    expect(await client.next()).toMatchObject({ t: "error", code: "bad_frame" });
    client.post('{"t":"ping"}');
    expect(await client.next()).toEqual({ t: "pong" });
    expect(await client.sendEnvelope(await envelopeFrom(fx, fx.people[0]))).toMatchObject({ t: "ack", seq: 1 });
  });
});

describe("outsiders get nothing", () => {
  /** A busy room: a log, wraps and messages that an outsider must never see. */
  async function busyRoom(): Promise<Fixture> {
    const fx = await roomWith(2);
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]));
    await fx.clients[1].next();
    return fx;
  }
  /** Members talk and change the membership while the outsider's socket exists. */
  async function activity(fx: Fixture): Promise<void> {
    await fx.clients[1].sendEnvelope(await envelopeFrom(fx, fx.people[1]));
    await fx.clients[0].next(); // the relayed message
    await fx.chain.append(fx.clients[0], OP.ADD, fx.people[0], { subject: await newIdentity(), role: 1 });
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]));
    await settle();
  }

  it("a non-member who authenticates correctly is shown a challenge and the door", async () => {
    const fx = await busyRoom();
    const { client, reply } = await login(fx.room, await newIdentity());
    expect(reply).toEqual(CLOSED(4403));
    await activity(fx);
    expect(client.received.map((frame) => frame.t)).toEqual(["challenge", "close"]);
    expect(Object.keys(client.received[0]).sort()).toEqual(["nonce", "t"]);
  });

  it("a socket that never authenticates receives no room traffic", async () => {
    const fx = await busyRoom();
    const { client } = await open(fx.room);
    await activity(fx);
    expect(client.received.map((frame) => frame.t)).toEqual(["challenge"]);
  });

  it("a non-member's requests are refused and change nothing", async () => {
    const fx = await busyRoom();
    const mallory = await newIdentity();
    const before = [await count(fx.room, "messages"), await count(fx.room, "log"), await count(fx.room, "members")];

    const attempts: Frame[] = [
      { t: "sync", msg_after: 0 },
      { t: "send", cid: "x", env: b64(await buildEnvelope(fx.room.bytes, fx.chain.epoch, mallory, { logHead: fx.chain.hash })) },
      await (async () => {
        const { entry, wraps } = await fx.chain.build(OP.ADD, mallory, { subject: mallory, role: 2 });
        return { t: "append", cid: "x", entry: b64(entry), wraps: wraps.map(b64) };
      })(),
    ];
    for (const frame of attempts) {
      const { client } = await open(fx.room);
      client.post(frame);
      expect(await client.next()).toEqual(CLOSED(4401));
      expect(client.received).toHaveLength(2);
    }
    expect([await count(fx.room, "messages"), await count(fx.room, "log"), await count(fx.room, "members")]).toEqual(before);
    expect(fx.clients.flatMap((member) => member.received.slice(-1))).not.toContainEqual(expect.objectContaining({ cid: "x" }));
  });

  it("a member of a different room gets nothing from this one", async () => {
    const mine = await busyRoom(); // Alice's room
    const theirs = await busyRoom(); // someone else's room
    const alice = mine.people[0];

    const { client, reply } = await login(theirs.room, alice);
    expect(reply).toEqual(CLOSED(4403));
    await activity(theirs);
    expect(client.received.map((frame) => frame.t)).toEqual(["challenge", "close"]);
    // And nothing from the other room leaked into her own sockets.
    const theirEnvelopes = (await query<{ envelope: ArrayBuffer }>(theirs.room, "SELECT envelope FROM messages")).map(
      (row) => b64(new Uint8Array(row.envelope)),
    );
    expect(theirEnvelopes).toHaveLength(3);
    const seenByAlice = mine.clients[0].received.map((frame) => frame.env ?? frame.entry);
    for (const envelope of theirEnvelopes) expect(seenByAlice).not.toContain(envelope);
  });

  it("a member's proof for one room does not open another", async () => {
    const mine = await busyRoom();
    const theirs = await busyRoom();
    const alice = mine.people[0];
    const { client, nonce } = await open(theirs.room);
    // Signed for her own room's ID, presented to the other room.
    client.post({ t: "auth", pub: alice.id, sig: b64(await alice.sign(authBody(nonce, mine.room.bytes, alice.pub))) });
    expect(await client.next()).toEqual(CLOSED(4401));
  });

  it("a member cannot post another room's envelope or entry into their own room", async () => {
    const mine = await busyRoom();
    const theirs = await busyRoom();
    const alice = mine.people[0];
    const foreign = await buildEnvelope(theirs.room.bytes, theirs.chain.epoch, alice, { logHead: theirs.chain.hash });
    expect(await mine.clients[0].sendEnvelope(foreign)).toMatchObject({ t: "error", code: "bad_envelope" });
    const { entry, wraps, bundle } = await theirs.chain.build(OP.ADD, alice, { subject: alice, role: 2 });
    expect(await mine.clients[0].append(entry, wraps, bundle)).toMatchObject({ t: "error", code: "bad_entry" });
    expect(await count(theirs.room, "messages")).toBe(1);
    expect(await count(theirs.room, "members")).toBe(2);
  });
});

describe("hibernation", () => {
  it("keeps the Room free of per-socket fields", async () => {
    const fx = await roomWith(2);
    const fields = await runInDurableObject(stubFor(fx.room), (instance) => Object.keys(instance).sort());
    // Two caches (does the schema exist; upgrades per address this minute), neither tied to a socket.
    expect(fields).toEqual(["ctx", "env", "schemaReady", "sql", "upgrades"]);
  });

  it("keeps each socket's phase and key in its attachment", async () => {
    const fx = await roomWith(2);
    await open(fx.room);
    const states = await attachments(fx.room);
    expect(states.filter((state) => state.phase === "ready").map((state) => (state as { pub: string }).pub).sort()).toEqual(
      fx.people.map((person) => person.id).sort(),
    );
    expect(states.filter((state) => state.phase === "pending")).toHaveLength(1);
  });

  it("can finish a handshake that was started before an eviction", async () => {
    const fx = await roomWith(1);
    const alice = fx.people[0];
    const { client, nonce } = await open(fx.room);
    await evictDurableObject(stubFor(fx.room));
    client.post({ t: "auth", pub: alice.id, sig: b64(await alice.sign(authBody(nonce, fx.room.bytes, alice.pub))) });
    expect((await client.next()).t).toBe("ready");
  });

  it("still knows who each socket is, and what it may do, after an eviction", async () => {
    const fx = await roomWith(2);
    const [alice, bob] = fx.people;
    const { client: pending } = await open(fx.room);
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, alice));
    await fx.clients[1].next();
    const before = await attachments(fx.room);

    await evictDurableObject(stubFor(fx.room)); // sockets hibernate; memory is wiped

    expect(await attachments(fx.room)).toEqual(before);
    // Bob's socket is still Bob: it cannot send as Alice, and can send as Bob.
    expect(await fx.clients[1].sendEnvelope(await envelopeFrom(fx, alice))).toMatchObject({ code: "sender_mismatch" });
    const fromBob = await envelopeFrom(fx, bob);
    expect(await fx.clients[1].sendEnvelope(fromBob)).toMatchObject({ t: "ack", seq: 2 });
    expect(await fx.clients[0].next()).toMatchObject({ t: "msg", seq: 2, env: b64(fromBob) });
    // The unauthenticated socket is still unauthenticated.
    await settle();
    expect(pending.received.map((frame) => frame.t)).toEqual(["challenge"]);
    pending.post({ t: "sync" });
    expect(await pending.next()).toEqual(CLOSED(4401));
  });

  it("keeps the signed context out of reach of a raw signature", async () => {
    // A signature over the bare structure, without the context prefix, must not verify.
    const fx = await roomWith(1);
    const alice = fx.people[0];
    const good = await envelopeFrom(fx, alice);
    const reSigned = cat(good.slice(0, -64), await alice.sign(cat(randomBytes(1), good.slice(0, -64))));
    expect(await fx.clients[0].sendEnvelope(reSigned)).toMatchObject({ code: "bad_signature" });
  });
});

describe("limits and hardening", () => {
  it("covers the create flag with the auth signature", async () => {
    const room = newRoom();
    const alice = await newIdentity();
    // Signed as a join, presented as a creation: the flag was changed in transit.
    const { client, nonce } = await open(room);
    client.post({ t: "auth", pub: alice.id, sig: b64(await alice.sign(authBody(nonce, room.bytes, alice.pub, HOST, false))), create: true });
    expect(await client.next()).toEqual(CLOSED(4401));
    expect(await tables(room)).toEqual([]);
  });

  it("marks replayed frames with the sync's id and says where the page ended", async () => {
    const fx = await roomWith(2);
    for (let i = 0; i < 3; i++) await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]));
    const bob = await join(fx.room, fx.people[1]);
    bob.post({ t: "sync", id: "s1", msg_after: 0, limit: 2 });
    const frames = [];
    for (;;) {
      const frame = await bob.next();
      frames.push(frame);
      if (frame.t === "synced") break;
    }
    expect(frames.map((frame) => frame.sync)).toEqual(frames.map(() => "s1"));
    expect(frames.at(-1)).toMatchObject({ t: "synced", msg_through: 2, more: true, msg_head: 3 });
    // A pushed frame carries no mark.
    await fx.clients[0].sendEnvelope(await envelopeFrom(fx, fx.people[0]));
    const pushed = await bob.next();
    expect(pushed.t).toBe("msg");
    expect(pushed).not.toHaveProperty("sync");
    // An empty page ends where it started.
    expect((await bob.sync({ msg_after: 4 })).synced.msg_through).toBe(4);
  });

  it("attaches a member's bundle only to the entry that brought them in this time", async () => {
    const fx = await roomWith(2);
    const [alice, bob] = fx.people;
    await fx.chain.append(fx.clients[0], OP.REMOVE, alice, { subject: bob });
    await fx.chain.append(fx.clients[0], OP.ADD, alice, { subject: bob, role: 1 });
    const { logs } = await fx.clients[0].sync();
    // seq 1 was bob's first ADD (no longer current), seq 3 his second.
    expect(logs.map((frame) => (frame.bundle ? frame.seq : null))).toEqual([0, null, null, 3]);
  });

  it("refuses, with its own close code, a room whose log was written under the old entry format", async () => {
    const fx = await roomWith(1);
    await runInDurableObject(stubFor(fx.room), (_room, state) => {
      state.storage.sql.exec("UPDATE log SET entry = ? WHERE seq = 0", new Uint8Array(228).buffer);
    });
    expect((await login(fx.room, fx.people[0])).reply).toEqual(CLOSED(4410));
  });

  it("refuses frames from a socket that is over its budget, then closes it", async () => {
    const fx = await roomWith(1);
    const client = fx.clients[0];
    const replies: string[] = [];
    // Cheap frames, far more than the burst allows.
    for (let i = 0; i < 200; i++) client.post({ t: "sync", limit: 0, id: String(i) });
    for (;;) {
      const frame = await client.next();
      replies.push(frame.t === "error" ? frame.code : frame.t);
      if (frame.t === "close") {
        expect(frame.code).toBe(4429);
        break;
      }
    }
    expect(replies).toContain("rate_limited");
    expect(replies.filter((reply) => reply === "synced").length).toBeLessThan(60);
  });

  it("refuses further unauthenticated sockets once a room has too many pending", async () => {
    const room = newRoom();
    for (let i = 0; i < 64; i++) await open(room);
    const response = await exports.default.fetch(`https://${HOST}/room/${room.id}/ws`, { headers: { Upgrade: "websocket" } });
    expect(response.status).toBe(429);
  });
});

describe("join requests", () => {
  /** A join request (SPEC §6.5), built independently of the client packages. */
  async function joinRequest(room: RoomRef, who: Identity, createdAt = Date.now()): Promise<Uint8Array> {
    const at = new Uint8Array(8);
    new DataView(at.buffer).setBigUint64(0, BigInt(createdAt));
    const body = cat(Uint8Array.of(1, 5), room.bytes, who.bundle, at);
    return cat(body, await who.sign(body));
  }
  /** Opens a socket and sends a join request instead of authenticating. */
  async function request(room: RoomRef, bytes: Uint8Array): Promise<Frame[]> {
    const { client } = await open(room);
    client.post({ t: "request", request: b64(bytes) });
    const frames: Frame[] = [];
    for (;;) {
      const frame = await client.next();
      frames.push(frame);
      if (frame.t === "close") return frames;
    }
  }
  const listRequests = async (client: Client): Promise<string[]> => {
    client.post({ t: "requests" });
    const reply = await client.next();
    expect(reply.t).toBe("requests");
    return reply.requests;
  };

  it("stores a request from a non-member, lists it to admins, and pushes it to connected admins", async () => {
    const fx = await roomWith(1);
    const carol = await newIdentity();
    const bytes = await joinRequest(fx.room, carol);
    expect(await request(fx.room, bytes)).toEqual([{ t: "requested" }, CLOSED(1000)]);
    expect(await fx.clients[0].next()).toEqual({ t: "join_request", request: b64(bytes) });
    expect(await listRequests(fx.clients[0])).toEqual([b64(bytes)]);
    // Requesting does not let the key in.
    expect((await login(fx.room, carol)).reply).toEqual(CLOSED(4403));
  });

  it("keeps one request per key: asking again replaces it", async () => {
    const fx = await roomWith(1);
    const carol = await newIdentity();
    await request(fx.room, await joinRequest(fx.room, carol, Date.now() - 1000));
    const second = await joinRequest(fx.room, carol);
    await request(fx.room, second);
    // The admin's socket was pushed both; the stored list holds only the newer one.
    await fx.clients[0].next();
    await fx.clients[0].next();
    expect(await listRequests(fx.clients[0])).toEqual([b64(second)]);
  });

  it("settles the request when the key is added, and tells the admins", async () => {
    const fx = await roomWith(1);
    const carol = await newIdentity();
    await request(fx.room, await joinRequest(fx.room, carol));
    await fx.clients[0].next(); // the push
    const { entry, wraps, bundle } = await fx.chain.build(OP.ADD, fx.people[0], { subject: carol, role: 1 });
    expect(await fx.clients[0].append(entry, wraps, bundle)).toMatchObject({ t: "appended" });
    expect(await fx.clients[0].next()).toEqual({ t: "request_closed", pub: carol.id });
    expect(await listRequests(fx.clients[0])).toEqual([]);
  });

  it("lets an admin dismiss a request, and only an admin", async () => {
    const fx = await roomWith(2); // alice admin, bob member
    const carol = await newIdentity();
    await request(fx.room, await joinRequest(fx.room, carol));
    await fx.clients[0].next();
    fx.clients[1].post({ t: "requests" });
    expect(await fx.clients[1].next()).toMatchObject({ t: "error", code: "not_admin" });
    fx.clients[1].post({ t: "dismiss", pub: carol.id });
    expect(await fx.clients[1].next()).toMatchObject({ t: "error", code: "not_admin" });
    fx.clients[0].post({ t: "dismiss", pub: carol.id });
    const replies = [await fx.clients[0].next(), await fx.clients[0].next()];
    expect(replies).toContainEqual({ t: "dismissed", pub: carol.id });
    expect(await listRequests(fx.clients[0])).toEqual([]);
    // Non-admins are never shown requests.
    expect(fx.clients[1].received.some((frame) => frame.t === "join_request")).toBe(false);
  });

  it.each([
    ["for another room", async (fx: Fixture, who: Identity) => joinRequest(newRoom(), who), "bad_request"],
    [
      "signed by a key other than the bundle's",
      async (fx: Fixture, who: Identity) => {
        const good = await joinRequest(fx.room, who);
        const mallory = await newIdentity();
        return cat(good.slice(0, 164), await mallory.sign(good.slice(0, 164)));
      },
      "bad_signature",
    ],
    [
      "altered after signing",
      async (fx: Fixture, who: Identity) => {
        const bytes = await joinRequest(fx.room, who);
        bytes[100] ^= 1;
        return bytes;
      },
      "bad_signature",
    ],
    ["dated an hour ago", async (fx: Fixture, who: Identity) => joinRequest(fx.room, who, Date.now() - 3_600_000), "clock_skew"],
    ["of the wrong length", async (fx: Fixture, who: Identity) => (await joinRequest(fx.room, who)).slice(0, 227), "bad_request"],
  ])("refuses a request %s", async (_label, build, code) => {
    const fx = await roomWith(1);
    const carol = await newIdentity();
    const frames = await request(fx.room, await build(fx, carol));
    expect(frames[0]).toMatchObject({ t: "error", code });
    expect(await listRequests(fx.clients[0])).toEqual([]);
  });

  it("refuses a request from a member, and one for a room that does not exist, storing nothing", async () => {
    const fx = await roomWith(2);
    expect((await request(fx.room, await joinRequest(fx.room, fx.people[1])))[0]).toMatchObject({ code: "already_member" });
    const nowhere = newRoom();
    expect(await request(nowhere, await joinRequest(nowhere, await newIdentity()))).toEqual([CLOSED(4404)]);
    expect(await tables(nowhere)).toEqual([]);
  });

  it("caps the number of pending requests", async () => {
    const fx = await roomWith(1);
    for (let i = 0; i < 50; i++) await request(fx.room, await joinRequest(fx.room, await newIdentity()));
    expect((await request(fx.room, await joinRequest(fx.room, await newIdentity())))[0]).toMatchObject({ code: "too_many_requests" });
  }, 30_000); // 51 identities and sockets
});
