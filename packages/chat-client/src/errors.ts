/**
 * Error codes surfaced by the session.
 *
 * Fatal codes (the session stops, closes its socket and does not reconnect,
 * because the server has shown it cannot be trusted or the client cannot go on):
 * `invalid_log`, `log_fork`, `log_incomplete`, `protocol`, `removed`,
 * `not_member`, `auth_failed`.
 *
 * Operation codes (one call fails, the session goes on): everything else,
 * including server error codes passed through from SPEC §8.3/§8.4
 * (`bad_envelope`, `rate_limited`, `bad_entry`, `bad_wraps`, `bad_bundle`, ...).
 */
export type SessionErrorCode =
  | "invalid_log"
  | "log_fork"
  | "log_incomplete"
  | "protocol"
  | "removed"
  | "not_member"
  | "auth_failed"
  | "closed"
  | "disconnected"
  | "timeout"
  | "no_room"
  | "room_exists"
  /** `create`: the server lets only some keys create rooms, and not this one (close code 4405). */
  | "create_closed"
  | "no_key"
  | "no_bundle"
  | "not_admin"
  /** `removeMember`/`makeAdmin`/`leave`: the identity is not a member in the verified log (e.g. already removed). */
  | "not_a_member"
  /** `makeAdmin`: the member is already an admin. */
  | "already_admin"
  /** `leave`: the last admin of a room with other members cannot leave. */
  | "last_admin"
  /** A first join was attempted without the room's genesis hash. */
  | "genesis_required"
  /** Non-fatal: a message named a log head this client cannot obtain; the server may be withholding entries. */
  | "log_suspect"
  | "retries_exhausted"
  | "bad_argument"
  | (string & {});

export class SessionError extends Error {
  readonly code: SessionErrorCode;
  constructor(code: SessionErrorCode, message: string, options?: { cause?: unknown }) {
    super(`${code}: ${message}`, options);
    this.name = "SessionError";
    this.code = code;
  }
}

export const isSessionError = (error: unknown, code?: SessionErrorCode): error is SessionError =>
  error instanceof SessionError && (code === undefined || error.code === code);
