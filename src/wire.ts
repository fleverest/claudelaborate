/**
 * Byte layouts from SPEC.md that the server reads. The server reads only
 * cleartext fields: it never decrypts anything and holds no keys.
 */
export type Bytes = Uint8Array<ArrayBuffer>;

/** Prefix of every signed message, SPEC.md §2. */
export const SIG_CONTEXT: Bytes = new Uint8Array(new TextEncoder().encode("claudelaborate/v1/sig\0"));
export const ZERO32: Bytes = new Uint8Array(32);

export const ROOM_ID_BYTES = 16;
export const ENTRY_BYTES = 260;
export const WRAP_BYTES = 128;
export const BUNDLE_BYTES = 138;
const ENVELOPE_HEADER_BYTES = 106;
const SIGNATURE_BYTES = 64;
/** Header, the smallest padded payload (64) with its GCM tag (16), signature. */
export const MIN_ENVELOPE_BYTES = ENVELOPE_HEADER_BYTES + 80 + SIGNATURE_BYTES;
export const MAX_ENVELOPE_BYTES = 65_536;

const VERSION = 0x01;
const TYPE_ENVELOPE = 0x01;
const TYPE_BUNDLE = 0x02;
const TYPE_ENTRY = 0x03;
const TYPE_AUTH = 0x04;

export const Op = { GENESIS: 1, ADD: 2, REMOVE: 3, LEAVE: 4, REKEY: 5, SET_ROLE: 6 } as const;
export const Role = { NONE: 0, MEMBER: 1, ADMIN: 2 } as const;

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export async function sha256(bytes: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// The group order L, little-endian, and the y coordinates of the small-order points.
const ORDER_L = Uint8Array.from([
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
]);
const SMALL_ORDER_Y = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];
const hex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

function acceptablePoint(point: Uint8Array): boolean {
  const y = point.slice();
  y[31] &= 0x7f;
  if (y[31] === 0x7f && y[0] >= 0xed && y.subarray(1, 31).every((byte) => byte === 0xff)) return false; // y >= p
  return !SMALL_ORDER_Y.includes(hex(y));
}

function canonicalScalar(scalar: Uint8Array): boolean {
  for (let i = 31; i >= 0; i--) {
    if (scalar[i] !== ORDER_L[i]) return scalar[i] < ORDER_L[i];
  }
  return false;
}

/**
 * The checks of SPEC.md §2 that come before the platform's Ed25519: canonical,
 * not-small-order public key and R, and S below the group order. The clients
 * apply the same checks (chat-crypto's `strictSignatureShape`), so that the
 * server never accepts a signature a client would reject.
 */
export function strictSignatureShape(pub: Uint8Array, sig: Uint8Array): boolean {
  return (
    pub.length === 32 &&
    sig.length === 64 &&
    acceptablePoint(pub) &&
    acceptablePoint(sig.subarray(0, 32)) &&
    canonicalScalar(sig.subarray(32))
  );
}

/** Verifies an Ed25519 signature over `SIG_CONTEXT || body`. Never throws. */
export async function verifySigned(pub: Uint8Array, sig: Uint8Array, body: Uint8Array): Promise<boolean> {
  if (!strictSignatureShape(pub, sig)) return false;
  try {
    const key = await crypto.subtle.importKey("raw", pub, "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, sig, concat(SIG_CONTEXT, body));
  } catch {
    return false; // not a valid public key
  }
}

/** The bytes a client signs to authenticate, SPEC.md §7. Null if the host is too long. */
export function authResponse(
  nonce: Uint8Array,
  roomId: Uint8Array,
  pub: Uint8Array,
  host: string,
  create = false,
): Bytes | null {
  const hostBytes = new TextEncoder().encode(host);
  if (hostBytes.length > 255) return null;
  const flags = create ? 0x01 : 0x00;
  return concat(Uint8Array.of(VERSION, TYPE_AUTH), nonce, roomId, pub, Uint8Array.of(flags, hostBytes.length), hostBytes);
}

const u32 = (bytes: Uint8Array, offset: number): number =>
  new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset);

/** A membership log entry, SPEC.md §6.1. */
export interface Entry {
  roomId: Bytes;
  seq: number;
  prevHash: Bytes;
  op: number;
  signer: Bytes;
  createdAt: number;
  epoch: number;
  keyCommit: Bytes;
  subject: Bytes;
  role: number;
  /** `H(key bundle)` of the subject for GENESIS and ADD; zeros otherwise. */
  bundleHash: Bytes;
  /** Bytes 0–195, the part covered by `sig`. */
  signed: Bytes;
  sig: Bytes;
}

export function parseEntry(bytes: Uint8Array): Entry | null {
  if (bytes.length !== ENTRY_BYTES || bytes[0] !== VERSION || bytes[1] !== TYPE_ENTRY) return null;
  return {
    roomId: bytes.slice(2, 18),
    seq: u32(bytes, 18),
    prevHash: bytes.slice(22, 54),
    op: bytes[54],
    signer: bytes.slice(55, 87),
    createdAt: Number(new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(87)),
    epoch: u32(bytes, 95),
    keyCommit: bytes.slice(99, 131),
    subject: bytes.slice(131, 163),
    role: bytes[163],
    bundleHash: bytes.slice(164, 196),
    signed: bytes.slice(0, 196),
    sig: bytes.slice(196),
  };
}

/** The cleartext parts of a message envelope, SPEC.md §4.1. The ciphertext is not exposed. */
export interface Envelope {
  roomId: Bytes;
  epoch: number;
  sender: Bytes;
  sentAt: number;
  /** Hash of the newest log entry the sender had verified. */
  logHead: Bytes;
  /** Everything except the trailing signature. */
  signed: Bytes;
  sig: Bytes;
}

export function parseEnvelope(bytes: Uint8Array): Envelope | null {
  if (bytes.length < MIN_ENVELOPE_BYTES || bytes.length > MAX_ENVELOPE_BYTES) return null;
  if (bytes[0] !== VERSION || bytes[1] !== TYPE_ENVELOPE) return null;
  return {
    roomId: bytes.slice(2, 18),
    epoch: u32(bytes, 18),
    sender: bytes.slice(22, 54),
    sentAt: Number(new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(54)),
    logHead: bytes.slice(62, 94),
    signed: bytes.slice(0, bytes.length - SIGNATURE_BYTES),
    sig: bytes.slice(bytes.length - SIGNATURE_BYTES),
  };
}

/** A key bundle, SPEC.md §3: an identity's X25519 key, signed by its Ed25519 key. */
export interface Bundle {
  ed25519: Bytes;
  createdAt: number;
  /** Bytes 0–73, the part covered by `sig`. */
  signed: Bytes;
  sig: Bytes;
  bytes: Bytes;
}

export function parseBundle(bytes: Uint8Array): Bundle | null {
  if (bytes.length !== BUNDLE_BYTES || bytes[0] !== VERSION || bytes[1] !== TYPE_BUNDLE) return null;
  const createdAt = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(66);
  return {
    ed25519: bytes.slice(2, 34),
    createdAt: Number(createdAt),
    signed: bytes.slice(0, 74),
    sig: bytes.slice(74),
    bytes: bytes.slice(),
  };
}

export const JOIN_REQUEST_BYTES = 228;
const TYPE_JOIN_REQUEST = 0x05;

/** A join request, SPEC.md §6.5: a key asking to be added, signed by that key. */
export interface JoinRequestFields {
  roomId: Bytes;
  bundle: Bundle;
  createdAt: number;
  /** Bytes 0–163, the part covered by `sig`. */
  signed: Bytes;
  sig: Bytes;
  bytes: Bytes;
}

export function parseJoinRequest(bytes: Uint8Array): JoinRequestFields | null {
  if (bytes.length !== JOIN_REQUEST_BYTES || bytes[0] !== VERSION || bytes[1] !== TYPE_JOIN_REQUEST) return null;
  const bundle = parseBundle(bytes.subarray(18, 156));
  if (!bundle) return null;
  return {
    roomId: bytes.slice(2, 18),
    bundle,
    createdAt: Number(new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(156)),
    signed: bytes.slice(0, 164),
    sig: bytes.slice(164),
    bytes: bytes.slice(),
  };
}

/** The addressing fields of a wrap record, SPEC.md §5.3. The wrapped key is not exposed. */
export interface Wrap {
  recipient: Bytes;
  keyEpoch: number;
  bytes: Bytes;
}

export function parseWrap(bytes: Uint8Array): Wrap | null {
  if (bytes.length !== WRAP_BYTES) return null;
  return { recipient: bytes.slice(0, 32), keyEpoch: u32(bytes, 32), bytes: bytes.slice() };
}
