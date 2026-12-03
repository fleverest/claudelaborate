/**
 * Making a member an admin (SET_ROLE, SPEC §6.2). Admins are equal: granting
 * admin rights changes only the subject's role, so the admin who grants them
 * stays an admin, and the room key does not rotate.
 */
import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { b64u, fromB64u, Op, parseEntry, Role } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { MemoryStore } from "../../src/index.js";
import { dumpRoom } from "./adversary";
import { client, type Client, type Frame, person, type Person, roomWith, until } from "./harness";

const idOf = (p: Person) => p.identity.id;

/** Records every frame a client sends. */
function recordOutbound(c: Client): Frame[] {
  const out: Frame[] = [];
  c.tap.outbound = (frame) => {
    out.push(frame);
    return frame;
  };
  return out;
}

/** The server's own members table: identity string to role. */
async function serverRoles(roomId: string): Promise<Map<string, number>> {
  const stub = env.ROOM.get(env.ROOM.idFromName(roomId));
  return runInDurableObject(stub, (_room, state) => {
    const roles = new Map<string, number>();
    for (const row of state.storage.sql.exec<{ pub: ArrayBuffer; role: number }>("SELECT pub, role FROM members")) {
      roles.set(b64u(new Uint8Array(row.pub)), row.role);
    }
    return roles;
  });
}

describe("makeAdmin", () => {
  it("the admin who grants admin rights stays an admin, in every view of the log", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);
    expect(a.session.members.get(idOf(alice))).toBe(Role.ADMIN);
    expect(a.session.members.get(idOf(bob))).toBe(Role.MEMBER);
    const before = a.session.logState;

    const sent = recordOutbound(a);
    const result = await a.session.makeAdmin(idOf(bob));
    expect(result).toMatchObject({ seq: before.seq + 1, epoch: before.epoch, member: idOf(bob) });

    // One SET_ROLE entry naming bob, signed by alice, with no new key and no wraps.
    const appends = sent.filter((f) => f.t === "append");
    expect(appends).toHaveLength(1);
    const entry = parseEntry(fromB64u(appends[0].entry));
    expect(entry).toMatchObject({ op: Op.SET_ROLE, role: Role.ADMIN, epoch: before.epoch });
    expect(b64u(entry.subject)).toBe(idOf(bob));
    expect(b64u(entry.signer)).toBe(idOf(alice));
    expect(entry.keyCommit).toEqual(before.keyCommit);
    expect(appends[0].wraps).toEqual([]);

    const expected = new Map([
      [idOf(alice), Role.ADMIN],
      [idOf(bob), Role.ADMIN],
      [idOf(carol), Role.MEMBER],
    ]);
    // Alice's own state, every other member's verified state, and the server all agree: alice is still an admin.
    expect(new Map(a.session.members)).toEqual(expected);
    await until(() => b.session.members.get(idOf(bob)) === Role.ADMIN, "bob sees himself as admin");
    await until(() => c.session.members.get(idOf(bob)) === Role.ADMIN, "carol sees bob as admin");
    expect(new Map(b.session.members)).toEqual(expected);
    expect(new Map(c.session.members)).toEqual(expected);
    expect(await serverRoles(roomId)).toEqual(expected);

    // A new device for carol verifies the whole log from GENESIS and reaches the same roles.
    c.session.close();
    const fresh = client(carol, roomId, { store: new MemoryStore() });
    await fresh.session.connect();
    expect(new Map(fresh.session.members)).toEqual(expected);
    fresh.session.close();

    // The room key was not rotated: everyone keeps sending on the same epoch.
    expect((await a.session.sendText("still here")).epoch).toBe(before.epoch);

    // Alice can still do everything an admin can.
    const dave = await person("dave");
    await a.session.addMember(dave.bundle);
    await a.session.makeAdmin(idOf(carol));
    expect(a.session.members.get(idOf(alice))).toBe(Role.ADMIN);
  });

  it("the new admin can add people, remove people and make others admins", async () => {
    const [alice, bob, carol, dave] = await Promise.all([person("alice"), person("bob"), person("carol"), person("dave")]);
    const { roomId, admin: a, others: [b, c] } = await roomWith(alice, [bob, carol]);

    // Before: bob is a plain member and cannot.
    await expect(b.session.addMember(dave.bundle)).rejects.toMatchObject({ code: "not_admin" });

    await a.session.makeAdmin(idOf(bob));
    await until(() => b.session.members.get(idOf(bob)) === Role.ADMIN, "bob sees himself as admin");

    await b.session.addMember(dave.bundle);
    await b.session.makeAdmin(idOf(carol));
    await b.session.removeMember(idOf(dave));
    await until(() => a.session.members.size === 3 && a.session.members.get(idOf(carol)) === Role.ADMIN, "alice sees bob's changes");
    await until(() => c.session.members.get(idOf(carol)) === Role.ADMIN, "carol sees herself as admin");

    // Every admin promotion left the granter an admin.
    const roles = new Map([
      [idOf(alice), Role.ADMIN],
      [idOf(bob), Role.ADMIN],
      [idOf(carol), Role.ADMIN],
    ]);
    expect(new Map(a.session.members)).toEqual(roles);
    expect(await serverRoles(roomId)).toEqual(roles);
  });

  it("only an admin can make someone an admin, and only a current member who is not one already", async () => {
    const [alice, bob, carol, mallory] = await Promise.all([person("alice"), person("bob"), person("carol"), person("mallory")]);
    const { roomId, admin: a, others: [b] } = await roomWith(alice, [bob, carol]);
    const logLength = (await dumpRoom(roomId)).log.length;

    const bobOut = recordOutbound(b);
    await expect(b.session.makeAdmin(idOf(carol))).rejects.toMatchObject({ code: "not_admin" });
    await expect(b.session.makeAdmin(idOf(bob))).rejects.toMatchObject({ code: "not_admin" });
    expect(bobOut.filter((f) => f.t === "append")).toEqual([]); // refused before anything was sent

    await expect(a.session.makeAdmin(idOf(alice))).rejects.toMatchObject({ code: "already_admin" });
    await expect(a.session.makeAdmin(idOf(mallory))).rejects.toMatchObject({ code: "not_a_member" });
    await expect(a.session.makeAdmin("not an id")).rejects.toMatchObject({ code: "bad_argument" });
    await expect(a.session.makeAdmin(new Uint8Array(31))).rejects.toMatchObject({ code: "bad_argument" });

    await a.session.makeAdmin(bob.identity.ed25519Pub); // raw key form works too
    await expect(a.session.makeAdmin(idOf(bob))).rejects.toMatchObject({ code: "already_admin" });
    expect((await dumpRoom(roomId)).log).toHaveLength(logLength + 1); // only the one SET_ROLE
  });

  it("two admins promote the same member at once: one SET_ROLE, the other fails with already_admin", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { roomId, admin: a, others: [b] } = await roomWith(alice, [bob, carol]);
    await a.session.makeAdmin(idOf(bob));
    await until(() => b.session.members.get(idOf(bob)) === Role.ADMIN, "bob sees himself as admin");

    const results = await Promise.allSettled([a.session.makeAdmin(idOf(carol)), b.session.makeAdmin(idOf(carol))]);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    const failed = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(failed).toHaveLength(1);
    expect(failed[0].reason).toMatchObject({ code: "already_admin" });

    const setRoles = (await dumpRoom(roomId)).log.map((r) => parseEntry(r.entry)).filter((e) => e.op === Op.SET_ROLE);
    expect(setRoles).toHaveLength(2); // bob's promotion and one of carol's
    await until(() => a.session.members.get(idOf(carol)) === Role.ADMIN && b.session.members.get(idOf(carol)) === Role.ADMIN, "both see carol as admin");
    expect(a.session.members.get(idOf(alice))).toBe(Role.ADMIN);
    expect(b.session.members.get(idOf(bob))).toBe(Role.ADMIN);
  });
});
