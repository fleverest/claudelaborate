/** Room storage, SPEC.md §10. */
export const SCHEMA_VERSION = 1;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT, WITHOUT ROWID;
-- keys: schema_version, room_id, creator, epoch, rekey_pending

CREATE TABLE IF NOT EXISTS log (
  seq         INTEGER PRIMARY KEY,
  hash        BLOB    NOT NULL,
  entry       BLOB    NOT NULL,
  received_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS members (
  pub       BLOB    PRIMARY KEY,
  role      INTEGER NOT NULL CHECK (role IN (1, 2)),
  added_seq INTEGER NOT NULL REFERENCES log(seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS bundles (       -- current members' key bundles
  pub    BLOB PRIMARY KEY REFERENCES members(pub),
  bundle BLOB NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS wraps (
  log_seq   INTEGER NOT NULL REFERENCES log(seq),
  recipient BLOB    NOT NULL,
  key_epoch INTEGER NOT NULL,
  wrap      BLOB    NOT NULL,
  PRIMARY KEY (log_seq, recipient, key_epoch)
) STRICT, WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS wraps_by_recipient ON wraps (recipient, key_epoch);

CREATE TABLE IF NOT EXISTS join_requests (  -- pending requests to be added, one per key
  pub         BLOB    PRIMARY KEY,
  request     BLOB    NOT NULL,           -- 228 bytes, as signed
  received_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS messages (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  msg_id      BLOB    NOT NULL UNIQUE,
  epoch       INTEGER NOT NULL,
  sender      BLOB    NOT NULL,
  received_at INTEGER NOT NULL,
  envelope    BLOB    NOT NULL
) STRICT;
`;

/** Creates the tables if this room has never been used. Safe to call every time. */
export function ensureSchema(sql: SqlStorage): void {
  sql.exec(SCHEMA);
  sql.exec("INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)", SCHEMA_VERSION);
}
