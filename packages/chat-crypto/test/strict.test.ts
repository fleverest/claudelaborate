/**
 * The signature-shape rules of SPEC §2: what every implementation refuses
 * before its platform's Ed25519 is asked, so that platforms cannot disagree.
 */
import { describe, expect, it } from "vitest";
import { strictSignatureShape as serverShape, verifySigned } from "../../../src/wire.ts";
import { concat, generateIdentity, randomBytes, sign, SIG_CONTEXT, verify } from "../src/index.js";
import { strictSignatureShape } from "../src/sig.js";
import { unhex } from "./util.ts";

// L, the order of the base point, little-endian.
const L = unhex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");

/** S + L as a 32-byte little-endian scalar: the classic malleated signature. */
function plusL(s: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  let carry = 0;
  for (let i = 0; i < 32; i++) {
    const sum = s[i] + L[i] + carry;
    out[i] = sum & 0xff;
    carry = sum >> 8;
  }
  return out;
}

const SMALL_ORDER = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  // The same points with the sign bit set.
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];
const NON_CANONICAL = [
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
  "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

describe("strict signature shape (§2)", () => {
  it("accepts honest keys and signatures, in the client and the server alike", async () => {
    for (let i = 0; i < 20; i++) {
      const { identity } = await generateIdentity();
      const body = randomBytes(40);
      const sig = await sign(identity, body);
      expect(strictSignatureShape(identity.ed25519Pub, sig)).toBe(true);
      expect(serverShape(identity.ed25519Pub, sig)).toBe(true);
      expect(await verify(identity.ed25519Pub, sig, body)).toBe(true);
      expect(await verifySigned(identity.ed25519Pub, sig, body)).toBe(true);
    }
  });

  it("refuses a signature whose S was replaced by S + L", async () => {
    const { identity } = await generateIdentity();
    const body = randomBytes(40);
    const sig = await sign(identity, body);
    const s = plusL(sig.subarray(32));
    // S + L only fits in 32 bytes for small S; when it does, it is the same signature mathematically.
    const malleated = concat(sig.subarray(0, 32), s);
    expect(strictSignatureShape(identity.ed25519Pub, malleated)).toBe(false);
    expect(serverShape(identity.ed25519Pub, malleated)).toBe(false);
    expect(await verify(identity.ed25519Pub, malleated, body)).toBe(false);
    expect(await verifySigned(identity.ed25519Pub, malleated, body)).toBe(false);
    // S = L exactly, and S = all ones.
    expect(strictSignatureShape(identity.ed25519Pub, concat(sig.subarray(0, 32), L))).toBe(false);
    expect(strictSignatureShape(identity.ed25519Pub, concat(sig.subarray(0, 32), new Uint8Array(32).fill(0xff)))).toBe(false);
  });

  it("refuses small-order and non-canonical points as a public key or as R", async () => {
    const { identity } = await generateIdentity();
    const sig = await sign(identity, randomBytes(8));
    for (const point of [...SMALL_ORDER, ...NON_CANONICAL].map(unhex)) {
      for (const shape of [strictSignatureShape, serverShape]) {
        expect(shape(point, sig)).toBe(false);
        expect(shape(identity.ed25519Pub, concat(point, sig.subarray(32)))).toBe(false);
      }
      expect(await verify(point, sig, randomBytes(8))).toBe(false);
    }
  });

  it("refuses the all-zero signature under a small-order key, which lax verifiers accept for any message", async () => {
    // With A of small order, R = identity and S = 0, the cofactored equation holds for every message.
    const key = unhex(SMALL_ORDER[2]);
    const sig = concat(unhex(SMALL_ORDER[1]), new Uint8Array(32));
    expect(await verify(key, sig, randomBytes(16))).toBe(false);
    expect(await verifySigned(key, sig, concat(SIG_CONTEXT, randomBytes(16)))).toBe(false);
  });

  it("refuses wrong lengths", () => {
    expect(strictSignatureShape(new Uint8Array(31), new Uint8Array(64))).toBe(false);
    expect(strictSignatureShape(randomBytes(32), new Uint8Array(63))).toBe(false);
  });
});
