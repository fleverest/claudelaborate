/**
 * Key fingerprints: a short rendering of an Ed25519 public key for display
 * when no nickname is set. Defined in SPEC.md ("Key fingerprints").
 *
 *   digest      = SHA-256("claudelaborate/v1/fingerprint" || 0x00 || ed25519_pub)
 *   fingerprint = base32(digest[0..10]) in groups of four, joined by "-"
 *
 * base32 uses Crockford's lowercase alphabet `0123456789abcdefghjkmnpqrstvwxyz`
 * (no i, l, o, u), most significant bits first, so 80 bits become exactly 16
 * characters, e.g. `7k2m-q9xd-4hfa-c0ne`.
 */
import { type Bytes, concat, expectBytes, utf8 } from "./bytes.js";

const CONTEXT = utf8("claudelaborate/v1/fingerprint\0");
export const FINGERPRINT_ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";
const FINGERPRINT_BYTES = 10;

export async function fingerprintBytes(ed25519Pub: Uint8Array): Promise<Bytes> {
  expectBytes(ed25519Pub, 32, "ed25519Pub");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(CONTEXT, ed25519Pub)));
  return digest.slice(0, FINGERPRINT_BYTES);
}

/** The display fingerprint of an Ed25519 public key, e.g. `7k2m-q9xd-4hfa-c0ne`. */
export async function fingerprint(ed25519Pub: Uint8Array): Promise<string> {
  const bytes = await fingerprintBytes(ed25519Pub);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += FINGERPRINT_ALPHABET[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  return out.match(/.{4}/g)!.join("-");
}
