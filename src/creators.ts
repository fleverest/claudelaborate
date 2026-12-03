/**
 * Who may create rooms: the operator's `ROOM_CREATORS` setting (a var in wrangler.jsonc).
 *
 * - Not set, or "*": anyone may create a room. Tests and `npm run dev` use "*".
 * - Otherwise: only the keys whose fingerprints it lists, separated by commas
 *   or whitespace. Empty means nobody.
 *
 * It limits only creating. Joining, asking to join and using existing rooms
 * are unchanged, and it has no say over who is in a room: that is the signed
 * membership log, which this server cannot forge.
 */
import { sha256 } from "./wire";

const CONTEXT = new TextEncoder().encode("claudelaborate/v1/fingerprint\0");
const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";

/** The display fingerprint of an Ed25519 public key (SPEC.md "Key fingerprints"), e.g. `7k2m-q9xd-4hfa-c0ne`. */
export async function fingerprintOf(ed25519Pub: Uint8Array): Promise<string> {
  const input = new Uint8Array(CONTEXT.length + ed25519Pub.length);
  input.set(CONTEXT);
  input.set(ed25519Pub, CONTEXT.length);
  const bytes = (await sha256(input)).slice(0, 10);
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ALPHABET[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  return out.match(/.{4}/g)!.join("-");
}

/** Whether `setting` (the ROOM_CREATORS value, undefined when not set) lets this key create a room. */
export async function mayCreateRooms(setting: string | undefined, ed25519Pub: Uint8Array): Promise<boolean> {
  if (setting === undefined) return true;
  const allowed = setting
    .toLowerCase()
    .split(/[\s,]+/)
    .filter((item) => item !== "");
  if (allowed.includes("*")) return true;
  return allowed.length > 0 && allowed.includes(await fingerprintOf(ed25519Pub));
}
