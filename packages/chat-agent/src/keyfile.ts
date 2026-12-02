/**
 * The agent's identity on disk.
 *
 * Format: one JSON file (UTF-8), written with mode 0600 in a directory
 * created with mode 0700, replaced atomically (write to a temporary file in
 * the same directory, fsync, rename).
 *
 *   {
 *     "type": "claudelaborate-agent-identity",
 *     "version": 1,
 *     "id": "<b64u ed25519 public key>",
 *     "bundle": "<b64u signed key bundle, SPEC §3>",
 *     "secret": { "protection": "none", "ed25519_seed": "<b64u>", "x25519": ["<b64u>", ...] }
 *            | { "protection": "passphrase", "backup": "<b64u identity backup, SPEC §13>" }
 *   }
 *
 * Why this shape:
 * - An agent usually runs unattended, so by default the private keys are
 *   stored unencrypted and protected by file permissions, like an SSH host
 *   key. A passphrase whose only copy sits next to the file (an env var, a
 *   config file) would add ceremony and no protection. `loadKeyFile` refuses
 *   a file that group or others can read or write, as ssh does.
 * - When the owner can supply a passphrase at start (a secrets manager, a
 *   prompt), the secret is stored as a SPEC §13 identity backup instead:
 *   PBKDF2-SHA-256 (600,000 iterations by default) and AES-256-GCM, the same
 *   format any client can import, so the agent's key can also be moved.
 * - The public parts (`id`, `bundle`) are kept in clear so `bundle` and
 *   `whoami` work without the passphrase. They are checked against the
 *   private keys on load, so a swapped bundle is detected.
 */
import { chmod, mkdir, open, readFile, rename, stat, unlink } from "node:fs/promises";
import { dirname } from "node:path";
import {
  b64u,
  buildKeyBundle,
  decryptBackup,
  encryptBackup,
  equal,
  fingerprint,
  fromB64u,
  generateIdentity,
  importIdentity,
  type Identity,
  type IdentitySecret,
  parseKeyBundle,
  verifyKeyBundle,
  wipeSecret,
} from "chat-crypto";

export const KEY_FILE_TYPE = "claudelaborate-agent-identity";

export interface LoadedIdentity {
  identity: Identity;
  /** The signed key bundle (SPEC §3): what a room admin needs to add this agent. */
  bundle: Uint8Array;
  /** `b64u(bundle)`, 184 characters. */
  bundleText: string;
  /** The identity string, `b64u(ed25519_pub)`. */
  id: string;
  /** SPEC §12 fingerprint, for display. */
  fingerprint: string;
  /**
   * A 32-byte key derived from the identity's private key, used to encrypt
   * room keys in the state directory. Exists only in memory.
   */
  stateKey: CryptoKey;
}

interface KeyFileJson {
  type: string;
  version: number;
  id: string;
  bundle: string;
  secret:
    | { protection: "none"; ed25519_seed: string; x25519: string[] }
    | { protection: "passphrase"; backup: string };
}

export class KeyFileError extends Error {
  constructor(
    readonly code: "exists" | "not_found" | "insecure_permissions" | "malformed" | "passphrase_required" | "bad_passphrase" | "mismatch",
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "KeyFileError";
  }
}

/** Writes `data` to `path` atomically with mode 0600. */
export async function writePrivateFile(path: string, data: string | Uint8Array): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
  const handle = await open(tmp, "wx", 0o600);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await rename(tmp, path);
  } catch (error) {
    await unlink(tmp).catch(() => undefined);
    throw error;
  }
}

async function stateKeyFrom(secret: IdentitySecret): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", secret.ed25519Seed, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(32),
      info: new TextEncoder().encode("claudelaborate-agent/v1/state-key"),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function describe(identity: Identity, bundle: Uint8Array, secret: IdentitySecret): Promise<LoadedIdentity> {
  return {
    identity,
    bundle,
    bundleText: b64u(bundle),
    id: identity.id,
    fingerprint: await fingerprint(identity.ed25519Pub),
    stateKey: await stateKeyFrom(secret),
  };
}

/**
 * Creates a new identity and writes it to `path`. Fails if the file exists
 * unless `overwrite`. With `passphrase`, the private keys are stored as a
 * SPEC §13 backup.
 */
export async function createKeyFile(
  path: string,
  options: { passphrase?: string; iterations?: number; overwrite?: boolean } = {},
): Promise<LoadedIdentity> {
  if (!options.overwrite) {
    const exists = await stat(path).then(
      () => true,
      () => false,
    );
    if (exists) throw new KeyFileError("exists", `${path} already exists`);
  }
  const { identity, secret } = await generateIdentity();
  try {
    const bundle = await buildKeyBundle(identity);
    const json: KeyFileJson = {
      type: KEY_FILE_TYPE,
      version: 1,
      id: identity.id,
      bundle: b64u(bundle),
      secret:
        options.passphrase !== undefined
          ? { protection: "passphrase", backup: b64u(await encryptBackup(secret, options.passphrase, { iterations: options.iterations })) }
          : { protection: "none", ed25519_seed: b64u(secret.ed25519Seed), x25519: secret.x25519.map(b64u) },
    };
    await writePrivateFile(path, `${JSON.stringify(json, null, 2)}\n`);
    await chmod(path, 0o600);
    return await describe(identity, bundle, secret);
  } finally {
    wipeSecret(secret);
  }
}

/** Reads only the public parts (no passphrase needed). Not verified against the private keys. */
export async function readPublicParts(path: string): Promise<{ id: string; bundle: Uint8Array; fingerprint: string; protection: string }> {
  const json = await readJson(path);
  const bundle = fromB64u(json.bundle);
  const parsed = parseKeyBundle(bundle);
  if (b64u(parsed.ed25519Pub) !== json.id) throw new KeyFileError("mismatch", "bundle and id disagree");
  await verifyKeyBundle(bundle, { expected: parsed.ed25519Pub });
  return { id: json.id, bundle, fingerprint: await fingerprint(parsed.ed25519Pub), protection: json.secret.protection };
}

async function readJson(path: string): Promise<KeyFileJson> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new KeyFileError("not_found", `${path} does not exist`);
    throw error;
  }
  let json: KeyFileJson;
  try {
    json = JSON.parse(text) as KeyFileJson;
  } catch {
    throw new KeyFileError("malformed", `${path} is not JSON`);
  }
  if (json?.type !== KEY_FILE_TYPE || json.version !== 1 || typeof json.id !== "string" || typeof json.bundle !== "string" || !json.secret) {
    throw new KeyFileError("malformed", `${path} is not a version 1 ${KEY_FILE_TYPE} file`);
  }
  return json;
}

/**
 * Loads the identity from `path`. Refuses a file group or others can access
 * (POSIX) unless `allowInsecurePermissions`. Needs `passphrase` if the file
 * is passphrase-protected. Checks that the stored bundle belongs to the keys.
 */
export async function loadKeyFile(
  path: string,
  options: { passphrase?: string; allowInsecurePermissions?: boolean } = {},
): Promise<LoadedIdentity> {
  if (process.platform !== "win32" && !options.allowInsecurePermissions) {
    const mode = (await stat(path).catch(() => null))?.mode;
    if (mode !== undefined && (mode & 0o077) !== 0) {
      throw new KeyFileError(
        "insecure_permissions",
        `${path} is accessible by group or others (mode ${(mode & 0o777).toString(8)}); run: chmod 600 ${path}`,
      );
    }
  }
  const json = await readJson(path);
  let secret: IdentitySecret;
  if (json.secret.protection === "passphrase") {
    if (options.passphrase === undefined) throw new KeyFileError("passphrase_required", `${path} is passphrase-protected`);
    try {
      secret = await decryptBackup(fromB64u(json.secret.backup), options.passphrase);
    } catch (error) {
      throw new KeyFileError("bad_passphrase", `could not decrypt ${path}: ${(error as Error).message}`);
    }
  } else if (json.secret.protection === "none") {
    try {
      secret = { ed25519Seed: fromB64u(json.secret.ed25519_seed), x25519: json.secret.x25519.map(fromB64u) };
    } catch {
      throw new KeyFileError("malformed", "bad key encoding");
    }
  } else {
    throw new KeyFileError("malformed", "unknown secret protection");
  }
  try {
    const identity = await importIdentity(secret);
    const bundle = fromB64u(json.bundle);
    const verified = await verifyKeyBundle(bundle, { expected: identity.ed25519Pub });
    if (identity.id !== json.id || !equal(verified.x25519Pub, identity.x25519.pub)) {
      throw new KeyFileError("mismatch", "the stored bundle does not match the private keys");
    }
    return await describe(identity, bundle, secret);
  } finally {
    wipeSecret(secret);
  }
}
