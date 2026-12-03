import { decodeRoomId, parseRoomPath, Room } from "./room";

export { Room };

async function agentInstructions(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return Response.json({ error: "method_not_allowed" }, { status: 405 });
  }
  const asset = await env.ASSETS.fetch(new URL("/agent.md", request.url));
  if (!asset.ok) return Response.json({ error: "not_found" }, { status: 404 });
  // The page writes this server as https://<server>; fill it in so its commands can be copied as they are.
  const text = (await asset.text()).replaceAll("https://<server>", new URL(request.url).origin);
  return new Response(request.method === "HEAD" ? null : text, {
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "Cache-Control": "no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    // Instructions for AI agents: web/public/agent.md, served as Markdown at a
    // path that is easy to say and to fetch.
    if (url.pathname === "/agent" || url.pathname === "/agent/") return agentInstructions(request, env);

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
