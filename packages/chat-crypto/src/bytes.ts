/**
 * Byte helpers shared by every module. Pure JavaScript plus the globals that
 * browsers, Node 20+ and Workers all provide (TextEncoder, atob, btoa,
 * crypto.getRandomValues).
 */
import { CryptoError } from "./errors.js";

/** A byte array backed by a plain ArrayBuffer, as WebCrypto expects. */
export type Bytes = Uint8Array<ArrayBuffer>;

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Byte equality. Runs in time that depends only on the lengths. */
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function isZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

/** A private copy of `bytes` backed by its own ArrayBuffer. */
export function copy(bytes: Uint8Array): Bytes {
  return new Uint8Array(bytes);
}

export function randomBytes(length: number): Bytes {
  const bytes = new Uint8Array(length);
  // getRandomValues fills at most 65,536 bytes per call.
  for (let i = 0; i < length; i += 65_536) crypto.getRandomValues(bytes.subarray(i, i + 65_536));
  return bytes;
}

export function u8(value: number): Bytes {
  if (!Number.isInteger(value) || value < 0 || value > 0xff) throw new RangeError(`not a u8: ${value}`);
  return Uint8Array.of(value);
}

export function u32(value: number): Bytes {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) throw new RangeError(`not a u32: ${value}`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

/** Encodes a u64. Only integers up to 2^53 - 1 are accepted. */
export function u64(value: number): Bytes {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`not a u64 this package can represent: ${value}`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

const view = (bytes: Uint8Array): DataView => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

export function readU32(bytes: Uint8Array, offset: number): number {
  return view(bytes).getUint32(offset);
}

/**
 * Reads a u64 as a number. Only timestamps are u64 in the spec, so values
 * above 2^53 - 1 (after the year 285,000) are rounded rather than rejected:
 * they are valid encodings, and every parser keeps the original bytes.
 */
export function readU64(bytes: Uint8Array, offset: number): number {
  return Number(view(bytes).getBigUint64(offset));
}

// ------------------------------------------------------------------ base64url

const B64U = /^[A-Za-z0-9_-]*$/;

/** Encodes bytes as base64url without padding (SPEC.md §2). */
export function b64u(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Decodes unpadded base64url. Only the canonical spelling is accepted: padding,
 * other alphabets and non-zero trailing bits are rejected, so every byte string
 * has exactly one text form. Throws `CryptoError("malformed")` otherwise.
 */
export function fromB64u(text: string): Bytes {
  if (typeof text !== "string" || !B64U.test(text) || text.length % 4 === 1) {
    throw new CryptoError("malformed", "not canonical base64url");
  }
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  if (b64u(bytes) !== text) throw new CryptoError("malformed", "not canonical base64url");
  return bytes;
}

// ----------------------------------------------------------------------- text

const encoder = new TextEncoder();
const strictDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const utf8 = (text: string): Bytes => new Uint8Array(encoder.encode(text));

/** Decodes UTF-8, throwing `CryptoError(code)` on invalid input. */
export function fromUtf8(bytes: Uint8Array, code: "bad_payload" | "malformed" = "malformed"): string {
  try {
    return strictDecoder.decode(bytes);
  } catch {
    throw new CryptoError(code, "invalid UTF-8");
  }
}

/** Throws a `TypeError` unless `value` is a Uint8Array of exactly `length` bytes. */
export function expectBytes(value: unknown, length: number, name: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new TypeError(`${name} must be a Uint8Array of ${length} bytes`);
  }
}
