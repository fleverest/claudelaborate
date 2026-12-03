import { describe, expect, it } from "vitest";
import { parseJoinRequest, verifySigned } from "../../../src/wire.ts";
import { buildJoinRequest, buildKeyBundle, generateIdentity, JOIN_REQUEST_BYTES, randomBytes, verifyJoinRequest } from "../src/index.js";
import { rejectsWith } from "./util.ts";

describe("join requests (§6.5)", () => {
  it("round-trips, and the server's parser reads the same fields and verifies the signature", async () => {
    const { identity } = await generateIdentity();
    const bundle = await buildKeyBundle(identity);
    const room = randomBytes(16);
    const bytes = await buildJoinRequest(identity, room, bundle, 1_760_000_000_000);
    expect(bytes).toHaveLength(JOIN_REQUEST_BYTES);
    const request = await verifyJoinRequest(bytes, room);
    expect(request.pub).toEqual(identity.ed25519Pub);
    expect(request.bundle.bytes).toEqual(bundle);
    expect(request.createdAt).toBe(1_760_000_000_000);
    const parsed = parseJoinRequest(bytes)!;
    expect(parsed.roomId).toEqual(room);
    expect(parsed.bundle.ed25519).toEqual(identity.ed25519Pub);
    expect(parsed.createdAt).toBe(1_760_000_000_000);
    expect(await verifySigned(parsed.bundle.ed25519, parsed.sig, parsed.signed)).toBe(true);
  });

  it("refuses a request for another room, a tampered one, and one signed by another key", async () => {
    const [{ identity: carol }, { identity: mallory }] = await Promise.all([generateIdentity(), generateIdentity()]);
    const room = randomBytes(16);
    const bytes = await buildJoinRequest(carol, room, await buildKeyBundle(carol));
    await rejectsWith(verifyJoinRequest(bytes, randomBytes(16)), "wrong_room");
    const tampered = bytes.slice();
    tampered[160] ^= 1; // created_at
    await rejectsWith(verifyJoinRequest(tampered, room), "bad_signature");
    const resigned = bytes.slice();
    resigned.set((await buildJoinRequest(mallory, room, await buildKeyBundle(mallory))).subarray(164), 164);
    await rejectsWith(verifyJoinRequest(resigned, room), "bad_signature");
    await rejectsWith(verifyJoinRequest(bytes.subarray(0, 227), room), "malformed");
  });

  it("will not build a request carrying someone else's bundle", async () => {
    const [{ identity: carol }, { identity: mallory }] = await Promise.all([generateIdentity(), generateIdentity()]);
    await expect(buildJoinRequest(carol, randomBytes(16), await buildKeyBundle(mallory))).rejects.toThrow(TypeError);
  });
});
