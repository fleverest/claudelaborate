/**
 * chat-agent: run an agent as a member of a claudelaborate room, from the
 * owner's machine. Node 22+.
 */
export { Agent, defaultHome, type AgentOptions, type IncomingMessage, type MessageHandler } from "./agent.js";
export { createKeyFile, loadKeyFile, readPublicParts, writePrivateFile, KeyFileError, KEY_FILE_TYPE, type LoadedIdentity } from "./keyfile.js";
export { FileStore } from "./filestore.js";
