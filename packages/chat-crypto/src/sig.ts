/**
 * Signatures with the context prefix of SPEC.md §2:
 * `sig = Ed25519.sign(sk, "claudelaborate/v1/sig" || 0x00 || body)`.
 */
import { type Bytes, concat, utf8 } from "./bytes.js";

export const SIG_CONTEXT: Bytes = utf8("claudelaborate/v1/sig\0");
export const SIGNATURE_BYTES = 64;
export const PUBLIC_KEY_BYTES = 32;

/** Anything that can sign: a non-extractable Ed25519 private `CryptoKey` is enough. */
export interface Signer {
  /** Raw 32-byte Ed25519 public key. */
  readonly ed25519Pub: Uint8Array;
  /** Ed25519 private key with the `sign` usage. */
  readonly signingKey: CryptoKey;
}

/** Signs `SIG_CONTEXT || body`. */
export async function sign(signer: Signer, body: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.sign("Ed25519", signer.signingKey, concat(SIG_CONTEXT, body)));
}

// The group order L and the field prime p, little-endian.
const ORDER_L = Uint8Array.from([
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]);
// The y coordinates of the points of small order (canonical encodings, sign bit clear).
const SMALL_ORDER_Y = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];
const hex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

/** True if the 32 bytes encode a point this protocol accepts as a key or as a signature's R. */
function acceptablePoint(point: Uint8Array): boolean {
  const y = point.slice();
  y[31] &= 0x7f; // drop the sign bit
  // Non-canonical: y >= p = 2^255 - 19.
  if (y[31] === 0x7f && y[0] >= 0xed && y.subarray(1, 31).every((byte) => byte === 0xff)) return false;
  return !SMALL_ORDER_Y.includes(hex(y));
}

/** True if the little-endian scalar is below the group order (a canonical S). */
function canonicalScalar(scalar: Uint8Array): boolean {
  for (let i = 31; i >= 0; i--) {
    if (scalar[i] !== ORDER_L[i]) return scalar[i] < ORDER_L[i];
  }
  return false; // equal to L
}

/**
 * The checks every implementation of this protocol applies before handing a
 * signature to its platform's Ed25519 (SPEC.md §2): the public key and R are
 * canonical encodings and not of small order, and S is below the group
 * order. Platforms disagree on exactly these edge cases, and a signature
 * that one member's client accepted and another's rejected would split a
 * room. Exported so the same function can be tested against vectors.
 */
export function strictSignatureShape(pub: Uint8Array, sig: Uint8Array): boolean {
  return (
    pub.length === PUBLIC_KEY_BYTES &&
    sig.length === SIGNATURE_BYTES &&
    acceptablePoint(pub) &&
    acceptablePoint(sig.subarray(0, 32)) &&
    canonicalScalar(sig.subarray(32))
  );
}

/**
 * Verifies an Ed25519 signature over `SIG_CONTEXT || body`. Returns false for a
 * bad signature, a public key or signature that fails `strictSignatureShape`,
 * or wrong lengths. Never throws.
 */
export async function verify(pub: Uint8Array, sig: Uint8Array, body: Uint8Array): Promise<boolean> {
  if (!strictSignatureShape(pub, sig)) return false;
  try {
    const key = await crypto.subtle.importKey("raw", concat(pub), "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, concat(sig), concat(SIG_CONTEXT, body));
  } catch {
    return false;
  }
}
