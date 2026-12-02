import { decodeRoomId, parseRoomPath, Room } from "./room";

export { Room };

export default {
  async fetch(request, env): Promise<Response> {
    const path = parseRoomPath(request.url);
    if (!path) return Response.json({ error: "not_found" }, { status: 404 });
    if (!decodeRoomId(path.roomId)) return Response.json({ error: "bad_room_id" }, { status: 400 });
    return env.ROOM.get(env.ROOM.idFromName(path.roomId)).fetch(request);
  },
} satisfies ExportedHandler<Env>;
