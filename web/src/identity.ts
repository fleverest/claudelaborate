/**
 * Identity lifecycle: create, back up, import, change the backup passphrase.
 *
 * chat-crypto's rule: private key bytes (`IdentitySecret`) exist only when an
 * identity is generated or a backup is decrypted; the `Identity` kept
 * afterwards holds non-extractable CryptoKeys and can never yield them. So a
 * backup can only be made at those two moments. This app therefore:
 *
 * - asks for a backup passphrase when it creates an identity, encrypts the
 *   backup (SPEC §13) right then, stores the *encrypted* blob next to the
 *   identity, and wipes the secret. "Export backup" later hands out that
 *   stored blob; no private key bytes are involved.
 * - lets the user decline a passphrase, after saying plainly that the
 *   identity can then never be backed up or moved (the secret is wiped, and
 *   the browser will not give the bytes back).
 * - on import, decrypts the backup, builds the non-extractable identity,
 *   keeps the same (still encrypted) blob as this device's backup, and wipes
 *   the secret.
 * - changes the passphrase by decrypting the stored blob with the old one and
 *   re-encrypting with the new one, wiping the secret in between.
 *
 * Passphrase strings cannot be wiped from JS memory; callers clear the inputs
 * that held them.
 */
import {
  buildKeyBundle,
  CryptoError,
  decryptBackup,
  DEFAULT_ITERATIONS,
  encryptBackup,
  equal,
  fromB64u,
  b64u,
  generateIdentity,
  importIdentity,
  type IdentitySecret,
  wipeSecret,
} from "chat-crypto";
import type { StoredIdentity } from "./appstore.js";

export const MIN_PASSPHRASE = 10;

export interface BackupOptions {
  /** PBKDF2 iterations; tests lower it. Default 600,000 (SPEC §13). */
  iterations?: number;
}

export function checkNewPassphrase(passphrase: string, confirm: string): string | null {
  if (passphrase.normalize("NFC").length < MIN_PASSPHRASE) return `Use at least ${MIN_PASSPHRASE} characters.`;
  if (passphrase.normalize("NFC") !== confirm.normalize("NFC")) return "The two passphrases differ.";
  return null;
}

/** Creates an identity. With a passphrase, the encrypted backup is made now, the only time it can be. */
export async function createIdentity(passphrase: string | null, options: BackupOptions = {}): Promise<StoredIdentity> {
  const { identity, secret } = await generateIdentity();
  try {
    const backup = passphrase === null ? null : await encryptBackup(secret, passphrase, { iterations: options.iterations ?? DEFAULT_ITERATIONS });
    const bundle = await buildKeyBundle(identity);
    return { identity, bundle, backup, createdAt: Date.now(), origin: "generated" };
  } finally {
    wipeSecret(secret);
  }
}

/** Reads backup text (b64u, as SPEC §13 writes it) or the raw blob from a file. */
export function parseBackupInput(input: string | Uint8Array): Uint8Array {
  if (input instanceof Uint8Array) {
    // A file may hold the raw blob ("CLBK" magic) or the text form.
    if (input.length >= 4 && input[0] === 0x43 && input[1] === 0x4c && input[2] === 0x42 && input[3] === 0x4b) return input;
    return parseBackupInput(new TextDecoder().decode(input));
  }
  const text = input.replace(/\s+/g, "");
  if (text === "") throw new CryptoError("bad_backup", "the backup is empty");
  let blob: Uint8Array;
  try {
    blob = fromB64u(text);
  } catch {
    throw new CryptoError("bad_backup", "the backup text is not valid");
  }
  return blob;
}

/** Decrypts a backup and builds the identity from it. The secret is wiped before returning. */
export async function importBackup(blob: Uint8Array, passphrase: string): Promise<StoredIdentity> {
  const secret = await decryptBackup(blob, passphrase);
  try {
    const identity = await importIdentity(secret);
    const bundle = await buildKeyBundle(identity);
    return { identity, bundle, backup: new Uint8Array(blob), createdAt: Date.now(), origin: "imported" };
  } finally {
    wipeSecret(secret);
  }
}

/** True if `passphrase` opens `stored.backup` and the backup belongs to this identity. */
export async function checkPassphrase(stored: StoredIdentity, passphrase: string): Promise<boolean> {
  if (!stored.backup) return false;
  let secret: IdentitySecret | null = null;
  try {
    secret = await decryptBackup(stored.backup, passphrase);
    const identity = await importIdentity(secret);
    return equal(identity.ed25519Pub, stored.identity.ed25519Pub);
  } catch (error) {
    if (error instanceof CryptoError && error.code === "bad_passphrase") return false;
    throw error;
  } finally {
    if (secret) wipeSecret(secret);
  }
}

/** Re-encrypts the stored backup under a new passphrase. Throws `bad_passphrase` if `oldPassphrase` is wrong. */
export async function changePassphrase(
  stored: StoredIdentity,
  oldPassphrase: string,
  newPassphrase: string,
  options: BackupOptions = {},
): Promise<Uint8Array> {
  if (!stored.backup) throw new Error("this identity has no backup to re-encrypt");
  const secret = await decryptBackup(stored.backup, oldPassphrase);
  try {
    const identity = await importIdentity(secret);
    if (!equal(identity.ed25519Pub, stored.identity.ed25519Pub)) throw new Error("the stored backup is for a different identity");
    return await encryptBackup(secret, newPassphrase, { iterations: options.iterations ?? DEFAULT_ITERATIONS });
  } finally {
    wipeSecret(secret);
  }
}

export const backupText = (blob: Uint8Array): string => b64u(blob);
