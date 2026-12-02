/**
 * Passphrase-encrypted identity backups. Defined in SPEC.md ("Identity backup").
 *
 *   0   4   magic "CLBK"
 *   4   1   format version = 0x01
 *   5   1   kdf = 0x01 (PBKDF2-HMAC-SHA-256)
 *   6   4   iterations (u32), 100,000 to 10,000,000
 *   10  16  salt, random
 *   26  12  nonce, random
 *   38  n   AES-256-GCM(key, nonce, aad = bytes 0..37, plaintext), with tag
 *
 *   key       = PBKDF2-HMAC-SHA-256(UTF-8(NFC(passphrase)), salt, iterations, 32)
 *   plaintext = ed25519_seed (32) || count (u8, >= 1) || count x25519 private keys (32 each)
 */
import { type Bytes, concat, copy, equal, randomBytes, readU32, u32, utf8 } from "./bytes.js";
import { CryptoError } from "./errors.js";
import type { IdentitySecret } from "./identity.js";

export const BACKUP_MAGIC: Bytes = utf8("CLBK");
export const BACKUP_VERSION = 0x01;
export const KDF_PBKDF2_SHA256 = 0x01;
export const DEFAULT_ITERATIONS = 600_000;
export const MIN_ITERATIONS = 100_000;
export const MAX_ITERATIONS = 10_000_000;
const HEADER_BYTES = 38;
const TAG_BYTES = 16;

async function deriveBackupKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  if (typeof passphrase !== "string" || passphrase.length === 0) throw new TypeError("passphrase must be a non-empty string");
  const material = await crypto.subtle.importKey("raw", utf8(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: copy(salt), iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Encrypts an identity's private keys under a passphrase. `iterations`
 * defaults to 600,000 and must be within [100,000, 10,000,000]. `salt` and
 * `nonce` are for test vectors only; leave them unset.
 */
export async function encryptBackup(
  secret: IdentitySecret,
  passphrase: string,
  options: { iterations?: number; salt?: Uint8Array; nonce?: Uint8Array } = {},
): Promise<Bytes> {
  const iterations = options.iterations ?? DEFAULT_ITERATIONS;
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new RangeError(`iterations must be between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}`);
  }
  if (!(secret.ed25519Seed instanceof Uint8Array) || secret.ed25519Seed.length !== 32) throw new TypeError("bad ed25519Seed");
  if (!Array.isArray(secret.x25519) || secret.x25519.length < 1 || secret.x25519.length > 255) {
    throw new TypeError("an identity secret holds 1 to 255 X25519 keys");
  }
  for (const key of secret.x25519) if (!(key instanceof Uint8Array) || key.length !== 32) throw new TypeError("bad X25519 key");
  const salt = options.salt ?? randomBytes(16);
  const nonce = options.nonce ?? randomBytes(12);
  if (salt.length !== 16 || nonce.length !== 12) throw new TypeError("salt is 16 bytes and nonce 12");

  const header = concat(BACKUP_MAGIC, Uint8Array.of(BACKUP_VERSION, KDF_PBKDF2_SHA256), u32(iterations), salt, nonce);
  const plaintext = concat(secret.ed25519Seed, Uint8Array.of(secret.x25519.length), ...secret.x25519);
  const key = await deriveBackupKey(passphrase, salt, iterations);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: copy(nonce), additionalData: header }, key, plaintext);
  plaintext.fill(0);
  return concat(header, new Uint8Array(ciphertext));
}

/**
 * Decrypts a backup. Throws `bad_backup` for a blob that is malformed or uses
 * unsupported parameters (checked before any key derivation, so a hostile blob
 * cannot demand unbounded work), and `bad_passphrase` when authentication
 * fails: a wrong passphrase or a modified blob, which cannot be told apart.
 */
export async function decryptBackup(blob: Uint8Array, passphrase: string): Promise<IdentitySecret> {
  if (!(blob instanceof Uint8Array) || blob.length < HEADER_BYTES + 33 + 32 + TAG_BYTES) {
    throw new CryptoError("bad_backup", "too short");
  }
  if (!equal(blob.subarray(0, 4), BACKUP_MAGIC)) throw new CryptoError("bad_backup", "not an identity backup");
  if (blob[4] !== BACKUP_VERSION) throw new CryptoError("bad_backup", `unsupported version ${blob[4]}`);
  if (blob[5] !== KDF_PBKDF2_SHA256) throw new CryptoError("bad_backup", `unsupported kdf ${blob[5]}`);
  const iterations = readU32(blob, 6);
  if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) throw new CryptoError("bad_backup", "iterations out of range");
  const count = (blob.length - HEADER_BYTES - TAG_BYTES - 33) / 32;
  if (!Number.isInteger(count) || count < 1 || count > 255) throw new CryptoError("bad_backup", "wrong length");

  const header = copy(blob.subarray(0, HEADER_BYTES));
  const key = await deriveBackupKey(passphrase, header.subarray(10, 26), iterations);
  let plaintext: Bytes;
  try {
    plaintext = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: header.slice(26, 38), additionalData: header },
        key,
        copy(blob.subarray(HEADER_BYTES)),
      ),
    );
  } catch {
    throw new CryptoError("bad_passphrase", "wrong passphrase, or the backup was modified");
  }
  if (plaintext[32] !== count) {
    plaintext.fill(0);
    throw new CryptoError("bad_backup", "key count does not match the length");
  }
  const secret: IdentitySecret = {
    ed25519Seed: plaintext.slice(0, 32),
    x25519: Array.from({ length: count }, (_, i) => plaintext.slice(33 + 32 * i, 65 + 32 * i)),
  };
  plaintext.fill(0);
  return secret;
}
