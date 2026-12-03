/**
 * Asking to be added to a room (SPEC.md §6.5). The joiner sends a signed join
 * request instead of authenticating; admins see it with its fingerprint and
 * approve it by adding the key. The joiner then connects as usual.
 */
import { b64u, buildJoinRequest, buildKeyBundle, fingerprint, type Identity } from "chat-crypto";
import { SessionError } from "./errors.js";
import { decodeRoomId, parseRoomRef, roomSocketUrl } from "./session.js";
import { defaultSocketFactory, type SocketFactory } from "./socket.js";

export interface RequestToJoinOptions {
  serverUrl: string;
  /** The room, as a room reference (`<room id>.<genesis hash>`) or a bare room ID. */
  roomId: string | Uint8Array;
  identity: Identity;
  /** This identity's key bundle; built if omitted. */
  bundle?: Uint8Array;
  socketFactory?: SocketFactory;
  roomPath?: (roomId: string) => string;
  timeoutMs?: number;
}

/**
 * Leaves a request to join the room. Resolves with this identity's
 * fingerprint, which the joiner should give the room's admins by some other
 * channel so that they approve the right request. Rejects with `no_room`,
 * `already_member`, `too_many_requests` or another server code.
 */
export async function requestToJoin(options: RequestToJoinOptions): Promise<{ id: string; fingerprint: string }> {
  const ref = typeof options.roomId === "string" ? parseRoomRef(options.roomId).roomId : options.roomId;
  const roomId = decodeRoomId(ref);
  const bundle = options.bundle ?? (await buildKeyBundle(options.identity));
  const request = await buildJoinRequest(options.identity, roomId, bundle);
  const result = { id: options.identity.id, fingerprint: await fingerprint(options.identity.ed25519Pub) };
  const socket = await (options.socketFactory ?? defaultSocketFactory)(roomSocketUrl(options.serverUrl, b64u(roomId), options.roomPath));
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (error: SessionError | null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.close(1000, "done");
      } catch {
        // already closed
      }
      if (error) reject(error);
      else resolve(result);
    };
    const timer = setTimeout(() => finish(new SessionError("timeout", "no answer to the join request")), options.timeoutMs ?? 20_000);
    socket.addEventListener("message", (event: { data: unknown }) => {
      let frame: Record<string, unknown>;
      try {
        frame = JSON.parse(String(event.data));
      } catch {
        return;
      }
      if (frame.t === "challenge") socket.send(JSON.stringify({ t: "request", request: b64u(request) }));
      else if (frame.t === "requested") finish(null);
      else if (frame.t === "error") {
        finish(new SessionError(typeof frame.code === "string" ? frame.code : "server_error", String(frame.message ?? "request refused")));
      }
    });
    socket.addEventListener("close", (event: { code?: number }) => {
      if (event.code === 4404) finish(new SessionError("no_room", "the room does not exist"));
      else if (event.code === 4410) finish(new SessionError("old_room", "the room was made with an older, incompatible version"));
      else finish(new SessionError("disconnected", `the server closed the connection (${event.code ?? "?"})`));
    });
  });
}
