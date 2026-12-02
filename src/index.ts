import { decodeRoomId, parseRoomPath, Room } from "./room";

export { Room };

export default {
  async fetch(request, env): Promise<Response> {
    const path = parseRoomPath(request.url);
    if (!path) return Response.json({ error: "not_found" }, { status: 404 });
    if (!decodeRoomId(path.roomId)) return Response.json({ error: "bad_room_id" }, { status: 400 });
    // Cloudflare always sets this header in production; without it (local runs, tests) there is no address to count.
    const address = request.headers.get("CF-Connecting-IP");
    if (address && !(await env.ROOM_LIMITER.limit({ key: address })).success) {
      return Response.json({ error: "rate_limited" }, { status: 429 });
    }
    return env.ROOM.get(env.ROOM.idFromName(path.roomId)).fetch(request);
  },
} satisfies ExportedHandler<Env>;
