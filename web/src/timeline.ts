/**
 * What a room's conversation view shows, as plain data (no DOM): accepted
 * messages, messages that failed a check, membership changes and key
 * failures. Items are persisted (the session delivers each message once; the
 * cursor then moves past it) and ordered deterministically, so history synced
 * on a new device reads in the same order as it did live.
 *
 * Order: by epoch; within an epoch, the rotating log entry that began it,
 * then key notices, then messages (and rejections) by server seq, then
 * non-rotating log entries (LEAVE, SET_ROLE) by log seq. Non-rotating entries
 * are therefore shown at the end of their epoch rather than at the exact
 * point between messages; the protocol gives no authenticated way to
 * interleave them more precisely.
 */
import type { ChatMessage, KeyEvent, MembershipEvent, RejectedMessage } from "chat-client";

interface Base {
  room: string;
  /** Unique within the room; see `itemKey`. */
  key: string;
  epoch: number;
  rank: number;
  seq: number;
  /** Local time this client first recorded the item. */
  recordedAt: number;
}

export interface MessageItem extends Base {
  type: "message";
  id: string;
  sender: string;
  own: boolean;
  kind: number;
  supported: boolean;
  text: string | null;
  bodyLength: number;
  sentAt: number;
  serverTime: number;
  parentMissing: boolean;
}

export interface RejectedItem extends Base {
  type: "rejected";
  code: string;
  reason: string;
  claimedSender: string | null;
  /** True if the epoch is the session's at the time, because the envelope did not parse. */
  epochGuessed: boolean;
}

export interface MembershipItem extends Base {
  type: "membership";
  op: MembershipEvent["op"];
  signer: string;
  subject: string | null;
  role: number;
}

export interface KeyNoticeItem extends Base {
  type: "key";
  code: string;
  reason: string;
}

export type TimelineItem = MessageItem | RejectedItem | MembershipItem | KeyNoticeItem;

const RANK_ROTATION = 0;
const RANK_KEY = 1;
const RANK_MESSAGE = 2;
const RANK_LATE_ENTRY = 3;
const ROTATING: ReadonlySet<string> = new Set(["GENESIS", "ADD", "REMOVE", "REKEY"]);

export function fromMessage(room: string, m: ChatMessage, now = Date.now()): MessageItem {
  return {
    room,
    key: `m:${m.id}`,
    epoch: m.epoch,
    rank: RANK_MESSAGE,
    seq: m.seq,
    recordedAt: now,
    type: "message",
    id: m.id,
    sender: m.sender,
    own: m.own,
    kind: m.kind,
    supported: m.supported,
    text: m.text,
    bodyLength: m.body.length,
    sentAt: m.sentAt,
    serverTime: m.serverTime,
    parentMissing: m.parentMissing,
  };
}

/** `currentEpoch` places a rejection whose envelope did not even parse. */
export function fromRejected(room: string, r: RejectedMessage, currentEpoch: number, now = Date.now()): RejectedItem {
  return {
    room,
    // Keyed by server seq: a pushed message rejected as "future epoch" is
    // retried after a resync, and if it then verifies, its message item
    // replaces this one (see `supersededRejection`).
    key: r.seq !== null ? `r:${r.seq}` : `r:x${now}-${Math.random().toString(36).slice(2)}`,
    epoch: r.claimedEpoch ?? currentEpoch,
    rank: RANK_MESSAGE,
    seq: r.seq ?? Number.MAX_SAFE_INTEGER,
    recordedAt: now,
    type: "rejected",
    code: r.code,
    reason: r.reason,
    claimedSender: r.claimedSender ?? null,
    epochGuessed: r.claimedEpoch === undefined,
  };
}

export function fromMembership(room: string, e: MembershipEvent, now = Date.now()): MembershipItem {
  return {
    room,
    key: `l:${e.seq}`,
    epoch: e.epoch,
    rank: ROTATING.has(e.op) ? RANK_ROTATION : RANK_LATE_ENTRY,
    seq: e.seq,
    recordedAt: now,
    type: "membership",
    op: e.op,
    signer: e.signer,
    subject: e.subject,
    role: e.role,
  };
}

/** Only failed key events become items; a key obtained is not news. */
export function fromKeyEvent(room: string, k: KeyEvent, now = Date.now()): KeyNoticeItem | null {
  if (k.ok) return null;
  return {
    room,
    key: `k:${k.epoch}`,
    epoch: Math.max(k.epoch, 0),
    rank: RANK_KEY,
    seq: 0,
    recordedAt: now,
    type: "key",
    code: k.code ?? "unknown",
    reason: k.reason ?? "",
  };
}

/** The rejection key a message item supersedes, if any. */
export function supersededRejection(item: MessageItem): string | null {
  return item.seq > 0 ? `r:${item.seq}` : null;
}

export function compareItems(a: TimelineItem, b: TimelineItem): number {
  return a.epoch - b.epoch || a.rank - b.rank || a.seq - b.seq || a.recordedAt - b.recordedAt || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
}

/** A run of consecutive `no_key` rejections, shown as one line. */
export interface NoKeyRun {
  type: "no_key_run";
  count: number;
  epochs: number[];
}

/**
 * Sorts items and folds runs of consecutive `no_key` rejections (typically
 * history from before this identity joined, which nobody shared with it) into
 * one entry, so they stay visible without drowning the conversation.
 */
export function arrange(items: readonly TimelineItem[]): (TimelineItem | NoKeyRun)[] {
  const out: (TimelineItem | NoKeyRun)[] = [];
  for (const item of [...items].sort(compareItems)) {
    const last = out[out.length - 1];
    if (item.type === "rejected" && item.code === "no_key") {
      if (last && last.type === "no_key_run") {
        last.count++;
        if (!last.epochs.includes(item.epoch)) last.epochs.push(item.epoch);
      } else out.push({ type: "no_key_run", count: 1, epochs: [item.epoch] });
      continue;
    }
    out.push(item);
  }
  return out;
}

const OP_TEXT: Record<string, string> = {
  GENESIS: "created the room",
  ADD: "added",
  REMOVE: "removed",
  LEAVE: "left the room",
  REKEY: "rotated the room key",
  SET_ROLE: "changed the role of",
};

export const roleName = (role: number): string => (role === 2 ? "admin" : role === 1 ? "member" : "none");

/**
 * A membership change as words. `name` renders an identity string (nickname,
 * fingerprint, or "you").
 */
export function describeMembership(item: MembershipItem, name: (id: string) => string): string {
  const signer = name(item.signer);
  switch (item.op) {
    case "GENESIS":
    case "LEAVE":
    case "REKEY":
      return `${signer} ${OP_TEXT[item.op]}.`;
    case "ADD":
      return `${signer} added ${item.subject ? name(item.subject) : "?"} as ${roleName(item.role)}.`;
    case "REMOVE":
      return `${signer} removed ${item.subject ? name(item.subject) : "?"}.`;
    case "SET_ROLE":
      return `${signer} made ${item.subject ? name(item.subject) : "?"} ${roleName(item.role)}.`;
    default:
      return `${signer}: log entry ${String(item.op)}.`;
  }
}

/** Explains a rejection code to a person. */
export function describeRejection(code: string): string {
  switch (code) {
    case "no_key":
      return "No key for this message's epoch (sent before you were added, and not shared with you).";
    case "bad_signature":
      return "Signature check failed: this message may have been forged or altered.";
    case "sender_not_allowed":
      return "The sender was not a member when this epoch began, according to the verified log.";
    case "not_current_member":
      return "Pushed live by a key that is no longer a member.";
    case "decrypt_failed":
      return "Could not be decrypted: altered, or encrypted under a different key.";
    case "replay":
      return "A copy of a message already received (replay).";
    case "stale_epoch":
    case "future_epoch":
    case "wrong_epoch":
      return "Sent under an epoch other than the current one.";
    case "wrong_room":
      return "Addressed to a different room.";
    case "rekey_pending":
      return "Sent while the room was waiting for a key rotation.";
    case "bad_payload":
    case "bad_padding":
    case "malformed":
      return "Not a valid message.";
    default:
      return "Failed verification.";
  }
}
