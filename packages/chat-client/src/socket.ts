/**
 * The WebSocket surface the session needs. Browser, Node 22+ and Workers
 * sockets all satisfy it, so a factory can return any of them, or a wrapper
 * (tests wrap one to play a hostile server).
 */
export interface SocketLike {
  send(data: string): void;
  close(code?: number, reason?: string): void;
  /** "message" events carry `data` (a string); "close" events carry `code` and `reason`; "error" events are opaque. */
  addEventListener(type: string, listener: (event: any) => void): void;
}

/** Opens a socket to `url` (a `ws:` or `wss:` URL). May be async. */
export type SocketFactory = (url: string) => SocketLike | Promise<SocketLike>;

/** The default factory: the platform's global `WebSocket`. */
export const defaultSocketFactory: SocketFactory = (url) => {
  const Ctor = (globalThis as { WebSocket?: new (url: string) => SocketLike }).WebSocket;
  if (!Ctor) throw new Error("no global WebSocket; pass socketFactory");
  return new Ctor(url);
};
