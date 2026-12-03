/**
 * Identities (SPEC.md §3): an Ed25519 signing key pair plus one or more X25519
 * key pairs for receiving wrapped room keys, and the signed key bundle.
 *
 * Design. WebCrypto cannot export a non-extractable key, but a backup needs
 * the private key bytes. So private key material exists as bytes in exactly
 * two places: the `IdentitySecret` returned once by `generateIdentity` (and
 * `rotateX25519`), and the `IdentitySecret` recovered from a backup. Both are
 * turned into an `Identity` whose private keys are non-extractable
 * `CryptoKey`s. An `Identity` is a plain object of `CryptoKey`s and byte
 * arrays, so a browser can store it in IndexedDB by structured clone; it
 * cannot leak its private keys as bytes, and it cannot make a backup. The
 * caller makes the backup from the `IdentitySecret` straight away (see
 * backup.ts) and then drops the secret.
 */
import { type Bytes, b64u, concat, copy, equal, readU64, u64, utf8 } from "./bytes.js";
import { CryptoError } from "./errors.js";
import { PUBLIC_KEY_BYTES, SIGNATURE_BYTES, type Signer, sign, verify } from "./sig.js";

export const VERSION = 0x01;
export const TYPE_ENVELOPE = 0x01;
export const TYPE_BUNDLE = 0x02;
export const TYPE_ENTRY = 0x03;
export const TYPE_AUTH = 0x04;

export const KEY_BUNDLE_BYTES = 138;

/** An X25519 key pair whose private half is a non-extractable `CryptoKey`. */
export interface X25519KeyPair {
  /** Raw 32-byte public key. */
  readonly pub: Bytes;
  /** Private key with the `deriveBits` usage. */
  readonly privateKey: CryptoKey;
}

/**
 * A usable identity. Holds no private key bytes, only non-extractable
 * `CryptoKey`s, and survives structured clone (IndexedDB, postMessage).
 */
export interface Identity extends Signer {
  /** Raw 32-byte Ed25519 public key. */
  readonly ed25519Pub: Bytes;
  /** `b64u(ed25519Pub)`, the identity string of SPEC.md §2. */
  readonly id: string;
  /** Non-extractable Ed25519 private key, `sign` only. */
  readonly signingKey: CryptoKey;
  /** The X25519 key pair published in the current key bundle. */
  readonly x25519: X25519KeyPair;
  /** Earlier X25519 key pairs, newest first, kept to unwrap old epochs (§3). */
  readonly previousX25519: readonly X25519KeyPair[];
}

/**
 * The private key bytes of an identity. Exists only to be put into a backup
 * (or, for a headless agent, into its own secret storage). Handle with care
 * and drop it when done; `wipeSecret` overwrites the arrays.
 */
export interface IdentitySecret {
  /** The 32-byte Ed25519 private key (RFC 8032 seed). */
  ed25519Seed: Bytes;
  /** 32-byte X25519 private keys, current first, then older ones newest first. At least one. */
  x25519: Bytes[];
}

// The PKCS #8 encoding of an X25519 private key is a fixed 16-byte prefix
// followed by the 32 raw bytes (RFC 8410).
const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

const subtle = (): SubtleCrypto => crypto.subtle;
type Usages = Parameters<SubtleCrypto["importKey"]>[4];

function jwkBytes(jwk: JsonWebKey, field: "d" | "x"): Bytes {
  const value = jwk[field];
  if (typeof value !== "string") throw new Error(`JWK export lacks "${field}"`);
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  if (out.length !== 32) throw new Error(`JWK "${field}" is not 32 bytes`);
  return out;
}

// ------------------------------------------------------------ public keys
//
// Firefox cannot export the public half of an Ed25519 or X25519 key that was
// imported from its private bytes (PKCS #8), so the public key cannot be
// learnt by import-then-export there. It is computed instead, with every
// secret-dependent step done by WebCrypto itself:
//
//   X25519:  pub = X25519(priv, 9), the base point.
//   Ed25519: the scalar is a = clamp(SHA-512(seed)[0..32]), and X25519 with
//            those 32 bytes (which X25519 clamps the same way) gives the
//            Montgomery u of a·B. Ed25519's y is (u - 1) / (u + 1) mod p, which
//            is public arithmetic. The encoding needs x's sign bit as well;
//            both values are tried, and the one whose test signature verifies
//            is kept, so a wrong result cannot get through.

const FIELD_P = (1n << 255n) - 19n;

function toBigLE(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function fromBigLE(n: bigint): Bytes {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}

function modPow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  base %= FIELD_P;
  for (; exponent > 0n; exponent >>= 1n, base = (base * base) % FIELD_P) if (exponent & 1n) result = (result * base) % FIELD_P;
  return result;
}

/** X25519(scalar, 9): the public key of 32 raw X25519 private key bytes. */
async function x25519BasePoint(scalar: Uint8Array): Promise<Bytes> {
  const pkcs8 = concat(PKCS8_X25519, scalar);
  try {
    const privateKey = await subtle().importKey("pkcs8", pkcs8, "X25519", false, ["deriveBits"]);
    const base = new Uint8Array(32);
    base[0] = 9;
    const publicKey = await subtle().importKey("raw", base, "X25519", false, []);
    // Cast: the Workers typings spell this member `$public`; every runtime reads `public`.
    const algorithm = { name: "X25519", public: publicKey } as unknown as Parameters<SubtleCrypto["deriveBits"]>[0];
    return new Uint8Array(await subtle().deriveBits(algorithm, privateKey, 256));
  } finally {
    pkcs8.fill(0);
  }
}

/**
 * The public key for 32 private key bytes, without exporting anything.
 * Exported for tests, which check it against keys the platform made.
 */
export async function derivePublicKey(raw: Uint8Array, algorithm: "Ed25519" | "X25519"): Promise<Bytes> {
  if (raw.length !== 32) throw new TypeError(`${algorithm} private key must be 32 bytes`);
  if (algorithm === "X25519") return x25519BasePoint(raw);

  const digest = new Uint8Array(await subtle().digest("SHA-512", copy(raw)));
  const u = toBigLE(await x25519BasePoint(digest.subarray(0, 32)));
  digest.fill(0);
  const y = (((u - 1n + FIELD_P) % FIELD_P) * modPow(u + 1n, FIELD_P - 2n)) % FIELD_P;
  const message = utf8("claudelaborate/v1/derive-public-key");
  for (const sign of [0, 0x80]) {
    const candidate = fromBigLE(y);
    candidate[31] |= sign;
    try {
      const signing = await importOkpJwk(raw, candidate, "Ed25519", false);
      const signature = await subtle().sign("Ed25519", signing, message);
      const verifying = await subtle().importKey("raw", candidate, "Ed25519", false, ["verify"]);
      if (await subtle().verify("Ed25519", verifying, signature, message)) return candidate;
    } catch {
      // A platform that checks the pair on import refuses the wrong candidate.
    }
  }
  throw new CryptoError("malformed", "could not work out the Ed25519 public key");
}

/** Imports a private key from its bytes and its public key, as JWK: the form every platform, Firefox included, handles. */
function importOkpJwk(raw: Uint8Array, pub: Uint8Array, algorithm: "Ed25519" | "X25519", extractable: boolean): Promise<CryptoKey> {
  const usages: Usages = algorithm === "Ed25519" ? ["sign"] : ["deriveBits"];
  return subtle().importKey("jwk", { kty: "OKP", crv: algorithm, d: b64u(raw), x: b64u(pub) }, algorithm, extractable, usages);
}

/**
 * Imports 32 private key bytes, returning the public key and a non-extractable
 * private key. `knownPub` skips working out the public key (a freshly
 * generated key comes with it).
 */
async function importPrivate(
  raw: Uint8Array,
  algorithm: "Ed25519" | "X25519",
  knownPub?: Uint8Array,
): Promise<{ pub: Bytes; privateKey: CryptoKey }> {
  if (raw.length !== 32) throw new TypeError(`${algorithm} private key must be 32 bytes`);
  const pub = knownPub ? copy(knownPub) : await derivePublicKey(raw, algorithm);
  return { pub, privateKey: await importOkpJwk(raw, pub, algorithm, false) };
}

/** Generates a key pair for `algorithm` with WebCrypto, returning its private bytes and public key. */
async function generatePrivate(algorithm: "Ed25519" | "X25519"): Promise<{ raw: Bytes; pub: Bytes }> {
  const usages: Usages = algorithm === "Ed25519" ? ["sign", "verify"] : ["deriveBits"];
  const pair = (await subtle().generateKey(algorithm, true, usages)) as CryptoKeyPair;
  const jwk = (await subtle().exportKey("jwk", pair.privateKey)) as JsonWebKey;
  return { raw: jwkBytes(jwk, "d"), pub: jwkBytes(jwk, "x") };
}

/**
 * Builds a usable identity from private key bytes. The returned keys are
 * non-extractable. Use this after decrypting a backup, or in an agent that
 * keeps its `IdentitySecret` in its own secret store.
 */
export async function importIdentity(secret: IdentitySecret): Promise<Identity> {
  if (!secret || !(secret.ed25519Seed instanceof Uint8Array) || !Array.isArray(secret.x25519) || secret.x25519.length === 0) {
    throw new TypeError("an IdentitySecret needs ed25519Seed and at least one X25519 key");
  }
  const signing = await importPrivate(secret.ed25519Seed, "Ed25519");
  const x25519 = await Promise.all(secret.x25519.map((raw) => importPrivate(raw, "X25519")));
  return {
    ed25519Pub: signing.pub,
    id: b64u(signing.pub),
    signingKey: signing.privateKey,
    x25519: x25519[0],
    previousX25519: x25519.slice(1),
  };
}

/**
 * Generates a new identity. `secret` is the only time the private key bytes
 * are available: make a backup from it now if one is wanted, then drop it.
 */
export async function generateIdentity(): Promise<{ identity: Identity; secret: IdentitySecret }> {
  const ed = await generatePrivate("Ed25519");
  const x = await generatePrivate("X25519");
  const secret: IdentitySecret = { ed25519Seed: ed.raw, x25519: [x.raw] };
  // The public keys came with the generated pairs; nothing needs working out.
  const signing = await importPrivate(ed.raw, "Ed25519", ed.pub);
  const exchange = await importPrivate(x.raw, "X25519", x.pub);
  const identity: Identity = { ed25519Pub: signing.pub, id: b64u(signing.pub), signingKey: signing.privateKey, x25519: exchange, previousX25519: [] };
  return { identity, secret };
}

/**
 * Replaces the current X25519 key pair (§3). The old pair moves to
 * `previousX25519`. `x25519Private` is the new key's private bytes: to keep a
 * backup complete, put it at the front of `IdentitySecret.x25519` and export
 * the backup again. Publish a new key bundle afterwards.
 */
export async function rotateX25519(identity: Identity): Promise<{ identity: Identity; x25519Private: Bytes }> {
  const generated = await generatePrivate("X25519");
  const x25519Private = generated.raw;
  const pair = await importPrivate(x25519Private, "X25519", generated.pub);
  return {
    identity: { ...identity, x25519: pair, previousX25519: [identity.x25519, ...identity.previousX25519] },
    x25519Private,
  };
}

/** Overwrites the private key bytes in `secret` with zeros (best effort; JS cannot guarantee erasure). */
export function wipeSecret(secret: IdentitySecret): void {
  secret.ed25519Seed.fill(0);
  for (const key of secret.x25519) key.fill(0);
}

// ---------------------------------------------------------------- key bundle

/** A parsed key bundle (SPEC.md §3). */
export interface KeyBundle {
  readonly ed25519Pub: Bytes;
  readonly x25519Pub: Bytes;
  readonly createdAt: number;
  /** All 138 bytes. */
  readonly bytes: Bytes;
}

declare const verifiedBundle: unique symbol;
/**
 * A key bundle whose signature has been checked against the expected identity.
 * Wrapping requires this type so that an unverified X25519 key cannot be used
 * by accident. (The brand exists only at compile time.)
 */
export type VerifiedKeyBundle = KeyBundle & { readonly [verifiedBundle]: true };

/** Builds and signs the key bundle for the identity's current X25519 key. */
export async function buildKeyBundle(identity: Identity, createdAt: number = Date.now()): Promise<Bytes> {
  const body = concat(Uint8Array.of(VERSION, TYPE_BUNDLE), identity.ed25519Pub, identity.x25519.pub, u64(createdAt));
  return concat(body, await sign(identity, body));
}

/** Parses a key bundle's fields without checking the signature. */
export function parseKeyBundle(bytes: Uint8Array): KeyBundle {
  if (!(bytes instanceof Uint8Array) || bytes.length !== KEY_BUNDLE_BYTES) {
    throw new CryptoError("malformed", "a key bundle is 138 bytes");
  }
  if (bytes[0] !== VERSION || bytes[1] !== TYPE_BUNDLE) throw new CryptoError("malformed", "not a v1 key bundle");
  return {
    ed25519Pub: bytes.slice(2, 34),
    x25519Pub: bytes.slice(34, 66),
    createdAt: readU64(bytes, 66),
    bytes: copy(bytes),
  };
}

/**
 * Verifies a key bundle fetched for `expected` (the identity the caller asked
 * for). Checks the structure, that the bundle is for `expected`, the
 * signature, and, if `previous` (the newest bundle already seen for that
 * identity) is given, that this one is not older and does not conflict with it.
 */
export async function verifyKeyBundle(
  bytes: Uint8Array,
  options: { expected: Uint8Array; previous?: KeyBundle | null },
): Promise<VerifiedKeyBundle> {
  if (!options || !(options.expected instanceof Uint8Array) || options.expected.length !== PUBLIC_KEY_BYTES) {
    throw new TypeError("verifyKeyBundle needs the expected Ed25519 public key");
  }
  const bundle = parseKeyBundle(bytes);
  if (!equal(bundle.ed25519Pub, options.expected)) {
    throw new CryptoError("wrong_identity", "the bundle is for a different identity");
  }
  const signed = bundle.bytes.subarray(0, KEY_BUNDLE_BYTES - SIGNATURE_BYTES);
  const sig = bundle.bytes.subarray(KEY_BUNDLE_BYTES - SIGNATURE_BYTES);
  if (!(await verify(bundle.ed25519Pub, sig, signed))) throw new CryptoError("bad_signature", "key bundle signature");
  const previous = options.previous;
  if (previous) {
    if (!equal(previous.ed25519Pub, bundle.ed25519Pub)) throw new TypeError("previous bundle is for another identity");
    if (bundle.createdAt < previous.createdAt) throw new CryptoError("stale_bundle", "older than a bundle already seen");
    if (bundle.createdAt === previous.createdAt && !equal(bundle.bytes, previous.bytes)) {
      throw new CryptoError("stale_bundle", "conflicts with a bundle already seen with the same created_at");
    }
  }
  return bundle as VerifiedKeyBundle;
}
