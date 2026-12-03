/**
 * The agent SDK: one identity (from a key file), one room, messages in and out.
 *
 *   const agent = await Agent.open({ keyFile, serverUrl, roomId });
 *   agent.onMessage(async (msg) => { if (msg.text) await agent.send(`echo: ${msg.text}`); });
 *   await agent.connect();
 *
 * Own messages are never passed to `onMessage` handlers, so an agent that
 * replies to what it reads cannot answer itself. History from before the
 * agent connected is not passed either unless `deliverHistory` is set, so a
 * restarted agent does not answer old messages again.
 */
import { homedir } from "node:os";
import { join } from "node:path";
import { type ChatMessage, parseRoomRef, RoomSession, type SessionError, type SessionState, type SocketFactory } from "chat-client";
import { fingerprint, fromB64u } from "chat-crypto";
import { FileStore } from "./filestore.js";
import { type LoadedIdentity, loadKeyFile } from "./keyfile.js";

export interface IncomingMessage extends ChatMessage {
  /** SPEC §12 fingerprint of the sender, for display. */
  senderFingerprint: string;
}

export interface AgentOptions {
  /** Path of the key file. Default `<home>/identity.json`. */
  keyFile?: string;
  /** Directory for the key file and state. Default `$CLAUDELABORATE_HOME` or `~/.claudelaborate`. */
  home?: string;
  /** Directory for per-room state. Default `<home>/state`. */
  stateDir?: string;
  /** Passphrase for a protected key file. */
  passphrase?: string;
  /** An identity already loaded (instead of `keyFile`). */
  identity?: LoadedIdentity;
  serverUrl: string;
  roomId: string;
  /** Pass messages from history (sync) to `onMessage` too. Default false. */
  deliverHistory?: boolean;
  socketFactory?: SocketFactory;
  /** Extra session options for tests. */
  session?: { reconnectDelayMs?: number; requestTimeoutMs?: number; pingIntervalMs?: number };
}

export type MessageHandler = (message: IncomingMessage) => void | Promise<void>;

export function defaultHome(): string {
  return process.env.CLAUDELABORATE_HOME ?? join(homedir(), ".claudelaborate");
}

export class Agent {
  readonly session: RoomSession;
  readonly store: FileStore;
  private readonly handlers = new Set<MessageHandler>();
  private readonly errorHandlers = new Set<(error: Error) => void>();
  private chain: Promise<void> = Promise.resolve();
  private readonly fingerprints = new Map<string, Promise<string>>();

  private constructor(
    readonly me: LoadedIdentity,
    options: AgentOptions,
    stateDir: string,
  ) {
    // `roomId` may be `<room>.<genesis>`; the session checks the genesis hash, the state file is named by the room alone.
    this.store = new FileStore(stateDir, parseRoomRef(options.roomId).roomId, me.stateKey);
    this.session = new RoomSession({
      serverUrl: options.serverUrl,
      roomId: options.roomId,
      identity: me.identity,
      bundle: me.bundle,
      store: this.store,
      keepRawKeys: true,
      socketFactory: options.socketFactory,
      ...options.session,
    });
    this.session.on("message", (message) => {
      if (message.own) return; // never hand the agent its own messages
      if (message.history && !options.deliverHistory) return;
      this.dispatch(message);
    });
    this.session.on("error", (error) => this.reportError(error));
  }

  /** Loads the identity and prepares a session. Does not connect. */
  static async open(options: AgentOptions): Promise<Agent> {
    const home = options.home ?? defaultHome();
    const me = options.identity ?? (await loadKeyFile(options.keyFile ?? join(home, "identity.json"), { passphrase: options.passphrase }));
    return new Agent(me, options, options.stateDir ?? join(home, "state"));
  }

  /** The agent's identity string. */
  get id(): string {
    return this.me.id;
  }
  get fingerprint(): string {
    return this.me.fingerprint;
  }
  get state(): SessionState {
    return this.session.state;
  }

  /** Joins the room (the agent must have been added by an admin). */
  connect(): Promise<void> {
    return this.session.connect();
  }

  /** Creates the room with this agent as its admin, or joins it if it already belongs to it. */
  create(): Promise<void> {
    return this.session.create();
  }

  /**
   * Registers a handler for messages from others. Handlers run one message at
   * a time, in order; an exception is reported to `onError` and does not stop
   * later messages. Returns a function that unregisters it.
   */
  onMessage(handler: MessageHandler): () => void {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  /** Session errors (verification failures, server errors) and handler exceptions. */
  onError(handler: (error: Error) => void): () => void {
    this.errorHandlers.add(handler);
    return () => this.errorHandlers.delete(handler);
  }

  /** Sends a text message. */
  send(text: string): Promise<ChatMessage> {
    return this.session.sendText(text);
  }

  /** Sends a structured JSON message (kind 0x02). */
  sendJson(value: unknown): Promise<ChatMessage> {
    return this.session.sendJson(value);
  }

  /** Adds a member from their key bundle (`b64u`, as printed by `bundle`). The agent must be an admin. */
  addMember(bundle: string, options: { admin?: boolean; shareHistory?: boolean; expectedId?: string } = {}) {
    return this.session.addMember(bundle, { role: options.admin ? 2 : 1, shareHistory: options.shareHistory, expectedId: options.expectedId });
  }

  /**
   * Removes a member (REMOVE). The agent must be an admin, and cannot remove
   * itself (use `leave`). The room key is rotated in the same log entry and
   * the new key is wrapped only for the members who remain, according to the
   * agent's own verified log. Fails with `not_a_member` if the member is not
   * (or no longer) in the room.
   *
   * @param member identity string (`b64u` Ed25519 key, as printed by `bundle`)
   */
  removeMember(member: string) {
    return this.session.removeMember(member);
  }

  /**
   * Makes a member an admin (SET_ROLE). The agent must be an admin, and stays
   * one. Fails with `not_a_member` if they are not in the room, and with
   * `already_admin` if they are an admin already.
   *
   * @param member identity string (`b64u` Ed25519 key, as printed by `bundle`)
   */
  makeAdmin(member: string) {
    return this.session.makeAdmin(member);
  }

  /**
   * Leaves the room (LEAVE). The room becomes rekey-pending: the next member
   * to send rotates the key first. The session ends in the `removed` state.
   */
  leave() {
    return this.session.leave();
  }

  /** Waits until every message handed to handlers so far has been handled. */
  idle(): Promise<void> {
    return this.chain;
  }

  /** Closes the connection. */
  async close(): Promise<void> {
    this.session.close();
    await this.chain;
  }

  private fingerprintOf(id: string): Promise<string> {
    let value = this.fingerprints.get(id);
    if (!value) this.fingerprints.set(id, (value = fingerprint(fromB64u(id))));
    return value;
  }

  private dispatch(message: ChatMessage): void {
    this.chain = this.chain.then(async () => {
      const incoming: IncomingMessage = { ...message, senderFingerprint: await this.fingerprintOf(message.sender) };
      for (const handler of [...this.handlers]) {
        try {
          await handler(incoming);
        } catch (error) {
          this.reportError(error instanceof Error ? error : new Error(String(error)));
        }
      }
    });
  }

  private reportError(error: Error | SessionError): void {
    for (const handler of [...this.errorHandlers]) {
      try {
        handler(error);
      } catch {
        // ignore
      }
    }
  }
}
