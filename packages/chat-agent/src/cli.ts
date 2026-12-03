#!/usr/bin/env node
/**
 * claudelaborate-agent: a small CLI around the agent SDK.
 *
 *   init                         create an identity (key file)
 *   bundle                       print what a room admin needs to add this agent
 *   create-room                  create a new room with this identity as admin
 *   add <bundle>                 add a member to a room (admin only)
 *   remove <id>                  remove a member and rotate the room key (admin only)
 *   make-admin <id>              make a member an admin; you stay one (admin only)
 *   leave                        leave a room (the next sender rotates the key)
 *   send <text>                  send one message
 *   listen                       print messages as they arrive (Ctrl-C to stop)
 *
 * Options: --home DIR (default $CLAUDELABORATE_HOME or ~/.claudelaborate),
 * --key FILE (default <home>/identity.json), --server URL, --room ID (or ID.GENESIS, as create-room prints),
 * --passphrase-env NAME (read the key file passphrase from this env var;
 * CLAUDELABORATE_PASSPHRASE is used if set), --admin, --share-history,
 * --expect-id ID, --history, --json.
 */
import { join } from "node:path";
import { parseArgs } from "node:util";
import { formatRoomRef, newRoomId, parseRoomRef } from "chat-client";
import { fingerprint, fromB64u } from "chat-crypto";
import { Agent, defaultHome } from "./agent.js";
import { createKeyFile, loadKeyFile, readPublicParts } from "./keyfile.js";

const USAGE = `usage: claudelaborate-agent <command> [options]

commands:
  init [--passphrase-env NAME] [--force]     create an identity in the key file
  bundle                                     print id, fingerprint and key bundle to hand to a room admin
  create-room --server URL [--room ID]       create a room; prints its ID
  add <bundle> --server URL --room ID [--admin] [--share-history] [--expect-id ID]
  remove <id> --server URL --room ID         remove a member (admin only); rotates the room key
  make-admin <id> --server URL --room ID     make a member an admin (admin only); you stay an admin
  leave --server URL --room ID               leave the room; the next sender rotates the key
  send <text> --server URL --room ID
  listen --server URL --room ID [--history] [--json]
  version                                    print which build this is

ROOM is what create-room prints: <room id>.<genesis hash>. Joining a room for the first
time needs both parts. In place of --server and --room you can give --link URL: the room
link as the web app shows it, https://<server>/#/r/<room id>.<genesis hash>.

common options: --home DIR, --key FILE, --passphrase-env NAME, --link URL

Instructions written for AI agents are served at <server>/agent.`;

/**
 * Splits a room link, `https://<server>/#/r/<room id>.<genesis hash>`, into the
 * server's origin and the room reference. The reference is checked later, when
 * the session parses it.
 */
/** The commit of the single-file build, set by scripts/build-agent-cli.mjs; absent when run from source. */
declare const __CLI_VERSION__: string | undefined;

export function parseRoomLink(link: string): { server: string; room: string } {
  let url: URL;
  try {
    url = new URL(link.trim());
  } catch {
    throw new Error("--link must be a room link: https://<server>/#/r/<room id>.<genesis hash>");
  }
  const match = /^#\/r\/([^/?#]+)$/.exec(url.hash);
  if (!match || (url.protocol !== "https:" && url.protocol !== "http:")) {
    throw new Error("--link must be a room link: https://<server>/#/r/<room id>.<genesis hash>");
  }
  return { server: url.origin, room: match[1] };
}

const OPTIONS = {
  home: { type: "string" },
  key: { type: "string" },
  server: { type: "string" },
  room: { type: "string" },
  link: { type: "string" },
  "passphrase-env": { type: "string" },
  force: { type: "boolean" },
  admin: { type: "boolean" },
  "share-history": { type: "boolean" },
  "expect-id": { type: "string" },
  history: { type: "boolean" },
  json: { type: "boolean" },
  help: { type: "boolean", short: "h" },
} as const;

/**
 * Identity strings, room IDs, key bundles and message text may start with "-"
 * (b64u uses "-" and "_"), and parseArgs would take such an argument for an
 * option: `--expect-id -Xk3…` fails as ambiguous, `remove -Xk3…` as an unknown
 * option. This rewrites argv so that only real options are read as options: a
 * string option takes the next argument as its value (attached with "="), and
 * every other argument is passed after "--" as a positional. Unknown `--words`
 * stay options, so parseArgs still rejects a mistyped option.
 */
export function normalizeArgs(argv: string[]): string[] {
  const spec = OPTIONS as Record<string, { type: string }>;
  const isOption = (arg: string) => arg === "-h" || /^--[a-z][a-z-]*(=|$)/.test(arg);
  const options: string[] = [];
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (!isOption(arg)) {
      positionals.push(arg);
      continue;
    }
    const next = argv[i + 1];
    const takesValue = !arg.includes("=") && spec[arg.slice(2)]?.type === "string";
    // A value is taken even if it starts with "-", but not if it is itself an option (a forgotten value).
    if (takesValue && next !== undefined && !(isOption(next) && spec[next.slice(2).split("=")[0]])) {
      options.push(`${arg}=${next}`);
      i++;
    } else {
      options.push(arg);
    }
  }
  return [...options, "--", ...positionals];
}

export async function main(argv: string[], out: (line: string) => void = console.log): Promise<number> {
  const { values, positionals } = parseArgs({
    args: normalizeArgs(argv),
    allowPositionals: true,
    options: OPTIONS,
  });
  const [command, ...rest] = positionals;
  if (!command || values.help) {
    out(USAGE);
    return command ? 0 : 2;
  }
  const home = values.home ?? defaultHome();
  const keyFile = values.key ?? join(home, "identity.json");
  const passphraseEnv = values["passphrase-env"] ?? "CLAUDELABORATE_PASSPHRASE";
  const passphrase = process.env[passphraseEnv] || undefined;
  if (values["passphrase-env"] && passphrase === undefined) throw new Error(`${passphraseEnv} is not set`);

  // A room link as the web app shows it carries both the server and the room reference.
  const fromLink = values.link === undefined ? null : parseRoomLink(values.link);
  if (fromLink && (values.server || values.room)) throw new Error("give either --link, or --server and --room, not both");
  const need = (name: "server" | "room"): string => {
    const value = fromLink ? fromLink[name] : values[name];
    if (!value) throw new Error(`--${name} is required (or give --link)`);
    return value;
  };
  const openAgent = async (roomId: string, deliverHistory = false) =>
    Agent.open({ home, serverUrl: need("server"), roomId, deliverHistory, identity: await loadKeyFile(keyFile, { passphrase }) });

  switch (command) {
    case "version":
      out(typeof __CLI_VERSION__ === "string" ? __CLI_VERSION__ : "built from source");
      return 0;
    case "init": {
      const me = await createKeyFile(keyFile, { passphrase, overwrite: values.force });
      out(`created ${keyFile}${passphrase ? " (passphrase-protected)" : " (mode 0600, no passphrase)"}`);
      if (!passphrase) {
        console.error(
          "warning: the private key is stored unencrypted, protected only by file permissions. " +
            "Anyone who can read this file can read this identity's rooms and sign as it. " +
            "Use --passphrase-env NAME to encrypt it if the passphrase can be supplied at start.",
        );
      }
      out(`id:          ${me.id}`);
      out(`fingerprint: ${me.fingerprint}`);
      out(`bundle:      ${me.bundleText}`);
      return 0;
    }
    case "bundle":
    case "whoami": {
      const pub = await readPublicParts(keyFile);
      out(`id:          ${pub.id}`);
      out(`fingerprint: ${pub.fingerprint}`);
      out(`bundle:      ${Buffer.from(pub.bundle).toString("base64url")}`);
      out("Hand the bundle to a room admin. They should confirm the id (or fingerprint) with you over another channel.");
      return 0;
    }
    case "create-room": {
      const roomId = values.room ?? newRoomId();
      const agent = await openAgent(roomId);
      await agent.create();
      // The reference pins the room's first entry, so whoever joins with it cannot be shown a different room.
      out(`room: ${formatRoomRef(parseRoomRef(roomId).roomId, agent.session.genesisHash)}`);
      await agent.close();
      return 0;
    }
    case "add": {
      const bundle = rest[0];
      if (!bundle) throw new Error("add needs the member's bundle");
      const agent = await openAgent(need("room"));
      await agent.connect();
      try {
        const result = await agent.addMember(bundle, {
          admin: values.admin,
          shareHistory: values["share-history"],
          expectedId: values["expect-id"],
        });
        const print = await fingerprint(fromB64u(result.member));
        out(`added ${result.member} (${print}) as ${values.admin ? "admin" : "member"} at log seq ${result.seq}, epoch ${result.epoch}`);
      } finally {
        await agent.close();
      }
      return 0;
    }
    case "remove": {
      const member = rest[0];
      if (!member) throw new Error("remove needs the member's id (as printed by `bundle`)");
      const agent = await openAgent(need("room"));
      await agent.connect();
      try {
        const result = await agent.removeMember(member);
        const print = await fingerprint(fromB64u(result.member));
        out(`removed ${result.member} (${print}) at log seq ${result.seq}; new epoch ${result.epoch}, key wrapped for ${agent.session.members.size} remaining member(s)`);
      } finally {
        await agent.close();
      }
      return 0;
    }
    case "make-admin": {
      const member = rest[0];
      if (!member) throw new Error("make-admin needs the member's id (as printed by `bundle`)");
      const agent = await openAgent(need("room"));
      await agent.connect();
      try {
        const result = await agent.makeAdmin(member);
        const print = await fingerprint(fromB64u(result.member));
        out(`made ${result.member} (${print}) an admin at log seq ${result.seq}`);
      } finally {
        await agent.close();
      }
      return 0;
    }
    case "leave": {
      const agent = await openAgent(need("room"));
      await agent.connect();
      try {
        const result = await agent.leave();
        out(`left the room at log seq ${result.seq}; it is rekey-pending until another member rotates the key`);
      } finally {
        await agent.close();
      }
      return 0;
    }
    case "send": {
      const text = rest.join(" ");
      if (!text) throw new Error("send needs text");
      const agent = await openAgent(need("room"));
      await agent.connect();
      const sent = await agent.send(text);
      out(`sent ${sent.id}`);
      await agent.close();
      return 0;
    }
    case "listen": {
      const agent = await openAgent(need("room"), values.history);
      agent.onMessage((msg) => {
        if (values.json) {
          out(JSON.stringify({ id: msg.id, sender: msg.sender, fingerprint: msg.senderFingerprint, kind: msg.kind, text: msg.text, sentAt: msg.sentAt, parentMissing: msg.parentMissing }));
        } else {
          const body = msg.supported ? msg.text : `[unsupported message kind ${msg.kind}]`;
          out(`${new Date(msg.serverTime).toISOString()} ${msg.senderFingerprint}${msg.parentMissing ? " (earlier messages may be missing)" : ""}: ${body}`);
        }
      });
      agent.session.on("rejected", (r) => console.error(`rejected message ${r.seq ?? "?"}: ${r.code} ${r.reason}`));
      agent.onError((error) => console.error(`error: ${error.message}`));
      await agent.connect();
      console.error(`listening as ${agent.fingerprint} in ${need("room")} (Ctrl-C to stop)`);
      await new Promise<void>((resolve) => {
        process.once("SIGINT", resolve);
        process.once("SIGTERM", resolve);
        agent.session.on("state", (state) => {
          if (state === "failed" || state === "removed" || state === "closed") resolve();
        });
      });
      await agent.close();
      return agent.session.error ? 1 : 0;
    }
    default:
      out(USAGE);
      return 2;
  }
}

const invokedDirectly = process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (invokedDirectly || process.argv[1]?.endsWith("claudelaborate-agent")) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error: unknown) => {
      console.error(`error: ${error instanceof Error ? error.message : String(error)}`);
      process.exit(1);
    },
  );
}
