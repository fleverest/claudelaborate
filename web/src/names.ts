/**
 * How identities are named on screen: the local nickname if the user set
 * one, otherwise the key's fingerprint (SPEC §12). Nicknames exist only in
 * this browser's IndexedDB; nothing here is ever sent.
 */
import { b64u, fingerprint, fromB64u, parseKeyBundle, verifyKeyBundle } from "chat-crypto";

export class Names {
  private readonly fingerprints = new Map<string, string>();

  constructor(
    public nicknames: Map<string, string>,
    public me: string | null,
  ) {}

  /** Computes and caches fingerprints so that `label` can be synchronous. */
  async ensure(ids: Iterable<string | null | undefined>): Promise<void> {
    for (const id of ids) {
      if (!id || this.fingerprints.has(id)) continue;
      try {
        this.fingerprints.set(id, await fingerprint(fromB64u(id)));
      } catch {
        this.fingerprints.set(id, "invalid-key");
      }
    }
  }

  fingerprintOf(id: string): string {
    return this.fingerprints.get(id) ?? "…";
  }

  nickname(id: string): string | undefined {
    return this.nicknames.get(id);
  }

  /** "you", the nickname, or "key <fingerprint>". */
  label(id: string, options: { you?: boolean } = {}): string {
    if (options.you !== false && id === this.me) return "you";
    const nick = this.nicknames.get(id);
    return nick ?? `key ${this.fingerprintOf(id)}`;
  }
}

export interface BundleInfo {
  id: string;
  fingerprint: string;
  createdAt: number;
  bytes: Uint8Array;
}

/**
 * Reads a pasted key bundle (b64u, SPEC §3) far enough to show who it claims
 * to be, and checks its self-signature. A valid signature only shows the
 * bundle is internally consistent, not who holds the key.
 */
export async function describeBundle(text: string): Promise<BundleInfo> {
  const cleaned = text.replace(/\s+/g, "");
  if (cleaned === "") throw new Error("Paste the key the person sent you.");
  let bytes: Uint8Array;
  try {
    bytes = fromB64u(cleaned);
  } catch {
    throw new Error("That is not a key: it is not valid base64url.");
  }
  if (bytes.length === 32) {
    throw new Error("That looks like a bare identity string. Ask for the full key (184 characters): it carries the key needed to give them the room key.");
  }
  let parsed;
  try {
    parsed = parseKeyBundle(bytes);
  } catch {
    throw new Error(`That is not a key bundle (expected 184 characters, got ${cleaned.length}).`);
  }
  try {
    await verifyKeyBundle(bytes, { expected: parsed.ed25519Pub });
  } catch {
    throw new Error("That key bundle has an invalid signature: it was altered or damaged. Ask for it again.");
  }
  return {
    id: b64u(parsed.ed25519Pub),
    fingerprint: await fingerprint(parsed.ed25519Pub),
    createdAt: parsed.createdAt,
    bytes: parsed.bytes,
  };
}
