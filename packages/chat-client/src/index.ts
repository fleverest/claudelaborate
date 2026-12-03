/**
 * chat-client: the session layer of the claudelaborate protocol (SPEC.md).
 * One `RoomSession` per room and socket. Depends only on chat-crypto and
 * platform globals (WebSocket, crypto, TextEncoder, timers), so it runs
 * unchanged in browsers and Node 22+.
 */
export {
  RoomSession,
  newRoomId,
  parseRoomRef,
  formatRoomRef,
  roomSocketUrl,
  type SessionOptions,
  type SessionState,
  type SessionEvents,
  type ChatMessage,
  type RejectedMessage,
  type MembershipEvent,
  type KeyEvent,
  type OpName,
  type AddMemberOptions,
  type EntryRequest,
  type AppendResult,
  type JoinRequestInfo,
} from "./session.js";
export { requestToJoin, type RequestToJoinOptions } from "./join.js";
export { SessionError, isSessionError, type SessionErrorCode } from "./errors.js";
export { MemoryStore, type RoomStore, type PinnedHead, type MessageCursor } from "./store.js";
export { defaultSocketFactory, type SocketLike, type SocketFactory } from "./socket.js";
