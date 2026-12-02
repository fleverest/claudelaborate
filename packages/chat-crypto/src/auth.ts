/**
 * The auth response (SPEC.md §7): the bytes a client signs to prove
 * possession of its Ed25519 key to a server.
 */
import { type Bytes, concat, expectBytes, utf8 } from "./bytes.js";
import { type Identity, TYPE_AUTH, VERSION } from "./identity.js";
import { ROOM_ID_BYTES } from "./roomkey.js";
import { sign, verify } from "./sig.js";

/**
 * The host to sign for a URL the client dialled: `URL.host`, lowercased. This
 * includes the port unless it is the scheme's default, which matches what the
 * server computes (`new URL(request.url).host`). See the report on §7: for a
 * non-TLS URL on port 80 this omits ":80" although §7 literally says to
 * include any port other than 443.
 */
export function authHost(url: string | URL): string {
  return new URL(url).host.toLowerCase();
}

function checkHost(host: string): Bytes {
  if (typeof host !== "string" || host.length === 0) throw new TypeError("host must be a non-empty string");
  if (host !== host.toLowerCase()) throw new TypeError("host must be lowercase");
  if (!/^[\x21-\x7e]+$/.test(host)) throw new TypeError("host must be printable ASCII (use the URL's punycode form)");
  const bytes = utf8(host);
  if (bytes.length > 255) throw new TypeError("host is longer than 255 bytes");
  return bytes;
}

/**
 * The signed bytes of §7: `0x01 0x04 || nonce || room_id || pub || host_len || host`.
 * `roomId` is null for an HTTP session, which encodes as 16 zero bytes.
 */
export function authResponse(fields: { nonce: Uint8Array; roomId: Uint8Array | null; pub: Uint8Array; host: string }): Bytes {
  expectBytes(fields.nonce, 32, "nonce");
  const roomId = fields.roomId ?? new Uint8Array(ROOM_ID_BYTES);
  expectBytes(roomId, ROOM_ID_BYTES, "roomId");
  expectBytes(fields.pub, 32, "pub");
  const host = checkHost(fields.host);
  return concat(Uint8Array.of(VERSION, TYPE_AUTH), fields.nonce, roomId, fields.pub, Uint8Array.of(host.length), host);
}

/**
 * Signs the auth response for `identity`. `host` must come from the URL the
 * client dialled (see `authHost`), never from anything the server sent.
 */
export async function signAuthResponse(
  identity: Identity,
  fields: { nonce: Uint8Array; roomId: Uint8Array | null; host: string },
): Promise<Bytes> {
  return sign(identity, authResponse({ ...fields, pub: identity.ed25519Pub }));
}

/** Verifies an auth response signature (for tests and for anyone playing the server role). */
export async function verifyAuthResponse(
  sig: Uint8Array,
  fields: { nonce: Uint8Array; roomId: Uint8Array | null; pub: Uint8Array; host: string },
): Promise<boolean> {
  return verify(fields.pub, sig, authResponse(fields));
}
