/**
 * Every check in this package that fails because of the input (rather than a
 * programming error such as a wrong argument type) throws a `CryptoError` with
 * one of these codes, so callers can tell the cases apart without parsing text.
 */
export type CryptoErrorCode =
  /** Wrong length, version, type or field encoding. */
  | "malformed"
  /** A signature does not verify (with the §2 context prefix) under the key it names. */
  | "bad_signature"
  /** The structure belongs to a different room than the caller expected. */
  | "wrong_room"
  /** The envelope's epoch is not the one the caller expected, or the room key is for another epoch. */
  | "wrong_epoch"
  /** The envelope's sender is not in the caller's allowed-sender set. */
  | "sender_not_allowed"
  /** The key bundle is for a different identity than expected. */
  | "wrong_identity"
  /** The key bundle is older than one already seen, or conflicts with it. */
  | "stale_bundle"
  /** AES-GCM authentication failed. */
  | "decrypt_failed"
  /** The `msg_id` was seen before (§4.4 step 5). */
  | "wrong_log_head"
  | "replay"
  /** The plaintext payload does not parse (§4.2). */
  | "bad_payload"
  /** The payload padding is not all zero, or not minimal. */
  | "bad_padding"
  /** X25519 failed or produced the all-zero shared secret (§5.3). */
  | "bad_key_agreement"
  /** A wrap record is addressed to someone else. */
  | "wrong_recipient"
  /** An unwrapped room key does not match the `key_commit` in the log (§5.3). */
  | "key_commit_mismatch"
  /** A log entry breaks a rule of §6.2 or §6.3. */
  | "invalid_entry"
  /** The log does not extend the one the caller had already verified (§6.3). */
  | "log_fork"
  /** A backup blob is malformed or uses unsupported parameters. */
  | "bad_backup"
  /** A backup did not decrypt: wrong passphrase, or the blob was altered. */
  | "bad_passphrase"
  /** A message is too large to encode. */
  | "too_large";

export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "CryptoError";
    this.code = code;
  }
}

export const isCryptoError = (error: unknown, code?: CryptoErrorCode): error is CryptoError =>
  error instanceof CryptoError && (code === undefined || error.code === code);
