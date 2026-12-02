/**
 * Room links and in-app routes.
 *
 * A room link is `<origin>/#/r/<room_id>`: the origin is the server (the app
 * talks only to the origin it was loaded from), the fragment names the room.
 * The fragment is never sent in an HTTP request, so the link cannot collide
 * with the Worker's `/room/:id/*` routes, the page request is always `GET /`
 * (a static asset), and the room ID stays out of request logs for the page
 * itself (the WebSocket URL still contains it, by protocol design). A link
 * never contains a key.
 */
import { b64u, fromB64u } from "chat-crypto";

export type Route =
  | { view: "home" }
  | { view: "room"; room: string }
  | { view: "settings" }
  | { view: "about" }
  | { view: "invalid"; reason: string };

/** True for a canonical b64u encoding of 16 bytes (SPEC §6.2: one room, one name). */
export function isRoomId(text: string): boolean {
  if (!/^[A-Za-z0-9_-]{22}$/.test(text)) return false;
  try {
    const bytes = fromB64u(text);
    return bytes.length === 16 && b64u(bytes) === text;
  } catch {
    return false;
  }
}

export function roomHash(room: string): string {
  return `#/r/${room}`;
}

export function roomLink(origin: string, room: string): string {
  return `${new URL(origin).origin}/${roomHash(room)}`;
}

/** Parses `location.hash`. Anything unrecognised is `invalid`, never interpreted. */
export function parseHash(hash: string): Route {
  const h = hash.startsWith("#") ? hash.slice(1) : hash;
  if (h === "" || h === "/") return { view: "home" };
  if (h === "/settings") return { view: "settings" };
  if (h === "/about") return { view: "about" };
  const match = /^\/r\/([^/?#]*)$/.exec(h);
  if (match) {
    return isRoomId(match[1]) ? { view: "room", room: match[1] } : { view: "invalid", reason: "That link does not contain a valid room ID." };
  }
  return { view: "invalid", reason: "This address is not a page of this app." };
}

/**
 * Accepts what a user pastes to join: a full room link for this origin, a bare
 * fragment, or a bare room ID. Returns the room ID, or an error message. A
 * link for another origin is refused: this app connects only to its own
 * origin (its Content-Security-Policy allows nothing else).
 */
export function parseJoinInput(input: string, origin: string): { room: string } | { error: string } {
  const text = input.trim();
  if (isRoomId(text)) return { room: text };
  if (text.startsWith("#")) {
    const route = parseHash(text);
    return route.view === "room" ? { room: route.room } : { error: "That is not a room link." };
  }
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return { error: "Paste a room link or a 22-character room ID." };
  }
  if (url.origin !== new URL(origin).origin) {
    return { error: `That link is for another server (${url.origin}). This app only connects to ${new URL(origin).origin}.` };
  }
  const route = parseHash(url.hash);
  return route.view === "room" ? { room: route.room } : { error: "That link does not name a room." };
}
