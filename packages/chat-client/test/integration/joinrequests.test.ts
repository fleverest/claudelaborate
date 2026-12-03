/** Join requests (SPEC §6.5): ask to be added, admins see the fingerprint and approve. */
import { b64u, buildJoinRequest, buildKeyBundle, fingerprint, fromB64u } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { formatRoomRef, requestToJoin } from "../../src/index.js";
import { client, person, type Person, roomWith, SERVER, tapFactory, texts, until } from "./harness.js";

const ask = (who: Person, roomId: string) =>
  requestToJoin({ serverUrl: SERVER, roomId, identity: who.identity, bundle: who.bundle, socketFactory: tapFactory().factory });

describe("join requests", () => {
  it("a request is listed to admins with its fingerprint, and approving it lets the requester in", async () => {
    const [alice, carol] = await Promise.all([person("alice"), person("carol")]);
    const { roomId, admin } = await roomWith(alice);
    const ref = formatRoomRef(roomId, admin.session.genesisHash);
    const pushed: string[] = [];
    admin.session.on("joinRequest", (r) => pushed.push(r.fingerprint));

    const asked = await ask(carol, ref);
    expect(asked.fingerprint).toBe(await fingerprint(carol.identity.ed25519Pub));
    await until(() => pushed.length === 1, "the admin is told live");
    expect(pushed).toEqual([asked.fingerprint]);

    const [request] = await admin.session.joinRequests();
    expect(request).toMatchObject({ id: carol.identity.id, fingerprint: asked.fingerprint });
    expect(b64u(request.bundle)).toBe(b64u(carol.bundle));

    // Asking does not let carol in.
    const early = client(carol, ref);
    await expect(early.session.connect()).rejects.toMatchObject({ code: "not_member" });

    const closed: string[] = [];
    admin.session.on("joinRequestClosed", (c) => closed.push(c.id));
    await admin.session.approveRequest(request);
    await until(() => closed.length === 1, "the request is settled");
    expect(closed).toEqual([carol.identity.id]);
    expect(await admin.session.joinRequests()).toEqual([]);

    await admin.session.sendText("welcome carol");
    const c = client(carol, ref);
    await c.session.connect();
    await until(() => texts(c).includes("welcome carol"));
  });

  it("an admin can dismiss a request; a member can neither list nor dismiss", async () => {
    const [alice, bob, carol] = await Promise.all([person("alice"), person("bob"), person("carol")]);
    const { roomId, admin, others: [b] } = await roomWith(alice, [bob]);
    const ref = formatRoomRef(roomId, admin.session.genesisHash);
    await ask(carol, ref);
    await expect(b.session.joinRequests()).rejects.toMatchObject({ code: "not_admin" });
    await expect(b.session.dismissRequest(carol.identity.id)).rejects.toMatchObject({ code: "not_admin" });
    expect(await admin.session.joinRequests()).toHaveLength(1);
    await admin.session.dismissRequest(carol.identity.id);
    expect(await admin.session.joinRequests()).toEqual([]);
  });

  it("refuses to ask for a room that does not exist, or as a member", async () => {
    const [alice, carol] = await Promise.all([person("alice"), person("carol")]);
    const { roomId, admin } = await roomWith(alice);
    const nowhere = b64u(crypto.getRandomValues(new Uint8Array(16)));
    await expect(ask(carol, nowhere)).rejects.toMatchObject({ code: "no_room" });
    await expect(ask(alice, formatRoomRef(roomId, admin.session.genesisHash))).rejects.toMatchObject({ code: "already_member" });
  });

  it("drops requests a hostile server forges or moves from another room, and never shows them", async () => {
    const [alice, carol, mallory] = await Promise.all([person("alice"), person("carol"), person("mallory")]);
    const { roomId, admin } = await roomWith(alice);
    const shown: string[] = [];
    admin.session.on("joinRequest", (r) => shown.push(r.id));
    // Carol's bundle, but signed by mallory: claims carol asked.
    const real = await buildJoinRequest(carol.identity, fromB64u(roomId), carol.bundle);
    const forged = real.slice();
    forged.set((await buildJoinRequest(mallory.identity, fromB64u(roomId), mallory.bundle)).subarray(164), 164);
    // A genuine request, for another room.
    const elsewhere = await buildJoinRequest(carol.identity, crypto.getRandomValues(new Uint8Array(16)), await buildKeyBundle(carol.identity));
    for (const bytes of [forged, elsewhere]) admin.current().deliver({ t: "join_request", request: b64u(bytes) });
    await until(() => admin.errors.filter((e) => e.code === "bad_request").length === 2, "both are refused");
    expect(shown).toEqual([]);
    // The same goes for a list the server returns.
    admin.tap.inbound = (frame) => (frame.t === "requests" ? { ...frame, requests: [b64u(forged), b64u(elsewhere), b64u(real)] } : frame);
    expect((await admin.session.joinRequests()).map((r) => r.id)).toEqual([carol.identity.id]);
  });
});
