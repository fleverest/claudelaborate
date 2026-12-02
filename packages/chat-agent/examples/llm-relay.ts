/**
 * Example: an agent that answers room messages with Claude.
 *
 * ┌──────────────────────────────────────────────────────────────────────────┐
 * │ PRIVACY WARNING. Messages are end-to-end encrypted up to this process.   │
 * │ The call to the Anthropic API below sends the DECRYPTED PLAINTEXT of     │
 * │ room messages (and recent context) off this machine to a third party.    │
 * │ Everyone in the room should know that this agent does this (SPEC §11).   │
 * └──────────────────────────────────────────────────────────────────────────┘
 *
 * Run (after `claudelaborate-agent init` and being added to a room):
 *   npm run build -w chat-agent && npx tsc -p packages/chat-agent/tsconfig.examples.json
 *   CLAUDELABORATE_SERVER=https://... CLAUDELABORATE_ROOM=<room id> \
 *     node packages/chat-agent/dist-examples/llm-relay.js
 * Credentials: ANTHROPIC_API_KEY, or a profile from `ant auth login`.
 */
import Anthropic from "@anthropic-ai/sdk";
import { Agent, type IncomingMessage } from "chat-agent";

const MODEL = "claude-opus-5-5";
const CONTEXT_MESSAGES = 30;

const serverUrl = process.env.CLAUDELABORATE_SERVER;
const roomId = process.env.CLAUDELABORATE_ROOM;
if (!serverUrl || !roomId) throw new Error("set CLAUDELABORATE_SERVER and CLAUDELABORATE_ROOM");

const anthropic = new Anthropic();
const agent = await Agent.open({ serverUrl, roomId, passphrase: process.env.CLAUDELABORATE_PASSPHRASE || undefined });

/** Recent room text, oldest first, for context. Kept only in memory. */
const recent: { who: string; text: string; own: boolean }[] = [];
const remember = (who: string, text: string, own: boolean): void => {
  recent.push({ who, text, own });
  if (recent.length > CONTEXT_MESSAGES) recent.shift();
};

async function reply(message: IncomingMessage): Promise<void> {
  // Never answer our own messages. Agent.onMessage already filters them; this
  // check makes the rule explicit and survives refactoring.
  if (message.own || message.sender === agent.id) return;
  if (!message.supported || message.kind !== 1 || !message.text) return;
  remember(message.senderFingerprint, message.text, false);

  const transcript = recent.map((m) => `${m.own ? "you" : m.who}: ${m.text}`).join("\n");

  // >>> PLAINTEXT LEAVES THIS MACHINE HERE: the transcript is sent to the Anthropic API. <<<
  const response = await anthropic.beta.messages.create({
    model: MODEL,
    max_tokens: 16000,
    // Chat replies: low effort keeps latency and cost down.
    output_config: { effort: "low" },
    // If the model declines on policy grounds, the API retries on a fallback model.
    betas: ["server-side-fallback-2026-07-01"],
    fallbacks: "default",
    system:
      "You are a participant in a small group chat. Participants are identified by short key fingerprints. " +
      "Reply to the latest message briefly and in plain text. You see only recent messages.",
    messages: [{ role: "user", content: `Recent messages, oldest first:\n${transcript}\n\nWrite your reply to the last message.` }],
  });

  if (response.stop_reason === "refusal") {
    console.error(`model declined (${response.stop_details?.category ?? "no category"})`);
    return;
  }
  const text = response.content
    .flatMap((block) => (block.type === "text" ? [block.text] : []))
    .join("")
    .trim();
  if (!text) return;
  await agent.send(text);
  remember("you", text, true);
}

agent.onMessage(reply);
agent.onError((error) => console.error(`error: ${error.message}`));
await agent.connect();
console.error(`answering in room ${roomId} as ${agent.fingerprint}; Ctrl-C to stop`);
process.once("SIGINT", () => void agent.close().then(() => process.exit(0)));
