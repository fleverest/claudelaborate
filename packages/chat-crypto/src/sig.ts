/**
 * Signatures with the context prefix of SPEC.md §2:
 * `sig = Ed25519.sign(sk, "claudelaborate/v1/sig" || 0x00 || body)`.
 */
import { type Bytes, concat, utf8 } from "./bytes.js";

export const SIG_CONTEXT: Bytes = utf8("claudelaborate/v1/sig\0");
export const SIGNATURE_BYTES = 64;
export const PUBLIC_KEY_BYTES = 32;

/** Anything that can sign: a non-extractable Ed25519 private `CryptoKey` is enough. */
export interface Signer {
  /** Raw 32-byte Ed25519 public key. */
  readonly ed25519Pub: Uint8Array;
  /** Ed25519 private key with the `sign` usage. */
  readonly signingKey: CryptoKey;
}

/** Signs `SIG_CONTEXT || body`. */
export async function sign(signer: Signer, body: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.sign("Ed25519", signer.signingKey, concat(SIG_CONTEXT, body)));
}

/**
 * Verifies an Ed25519 signature over `SIG_CONTEXT || body`. Returns false for a
 * bad signature, a public key that is not a valid encoding, or wrong lengths.
 * Never throws.
 */
export async function verify(pub: Uint8Array, sig: Uint8Array, body: Uint8Array): Promise<boolean> {
  if (pub.length !== PUBLIC_KEY_BYTES || sig.length !== SIGNATURE_BYTES) return false;
  try {
    const key = await crypto.subtle.importKey("raw", concat(pub), "Ed25519", false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, concat(sig), concat(SIG_CONTEXT, body));
  } catch {
    return false;
  }
}
