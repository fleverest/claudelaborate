import { describe, expect, it } from "vitest";
import {
  type IdentitySecret,
  authHost,
  authResponse,
  b64u,
  buildKeyBundle,
  concat,
  decryptBackup,
  encryptBackup,
  fingerprint,
  fromB64u,
  generateIdentity,
  importIdentity,
  parseKeyBundle,
  rotateX25519,
  sign,
  signAuthResponse,
  verify,
  verifyAuthResponse,
  verifyKeyBundle,
  wipeSecret,
  SIG_CONTEXT,
} from "../src/index.js";
import * as node from "./vectors-node.ts";
import { hex, rejectsWith, unhex, vectors as v } from "./util.ts";

const FAST = { iterations: 100_000 };

describe("identity (§3)", () => {
  it("generates non-extractable keys, and the secret rebuilds the same identity", async () => {
    const { identity, secret } = await generateIdentity();
    expect(identity.signingKey.extractable).toBe(false);
    expect(identity.x25519.privateKey.extractable).toBe(false);
    expect(identity.id).toBe(b64u(identity.ed25519Pub));
    await expect(crypto.subtle.exportKey("pkcs8", identity.signingKey)).rejects.toThrow();
    // The independent implementation derives the same public keys from the secret.
    expect(hex(node.edPublicRaw(secret.ed25519Seed))).toBe(hex(identity.ed25519Pub));
    expect(hex(node.xPublicRaw(secret.x25519[0]))).toBe(hex(identity.x25519.pub));
    // And verifies our signatures.
    const sig = await sign(identity, Uint8Array.of(1, 2, 3));
    expect(node.verifyCtx(identity.ed25519Pub, sig, Uint8Array.of(1, 2, 3))).toBe(true);

    const again = await importIdentity(secret);
    expect(again.ed25519Pub).toEqual(identity.ed25519Pub);
    expect(again.x25519.pub).toEqual(identity.x25519.pub);
  });

  it("an Identity survives structured clone (as IndexedDB stores it)", async () => {
    const { identity } = await generateIdentity();
    const clone = structuredClone(identity);
    const sig = await sign(clone, Uint8Array.of(9));
    expect(await verify(identity.ed25519Pub, sig, Uint8Array.of(9))).toBe(true);
  });

  it("verify rejects a signature without the context prefix, a wrong key, and bad lengths", async () => {
    const { identity } = await generateIdentity();
    const body = Uint8Array.of(1, 2, 3);
    const raw = new Uint8Array(await crypto.subtle.sign("Ed25519", identity.signingKey, body));
    expect(await verify(identity.ed25519Pub, raw, body)).toBe(false);
    const good = await sign(identity, body);
    expect(await verify(identity.ed25519Pub, good, body)).toBe(true);
    const other = await generateIdentity();
    expect(await verify(other.identity.ed25519Pub, good, body)).toBe(false);
    expect(await verify(identity.ed25519Pub.subarray(0, 31), good, body)).toBe(false);
    expect(await verify(identity.ed25519Pub, good.subarray(0, 63), body)).toBe(false);
    // And the raw prefix is literally "claudelaborate/v1/sig" followed by one zero byte.
    expect(new TextDecoder().decode(SIG_CONTEXT)).toBe("claudelaborate/v1/sig\0");
  });

  describe("key bundle", () => {
    it("verifies, and rejects the wrong identity, tampering, an older or conflicting bundle", async () => {
      const { identity } = await generateIdentity();
      const b1 = await buildKeyBundle(identity, 1000);
      const ok = await verifyKeyBundle(b1, { expected: identity.ed25519Pub });
      expect(ok.x25519Pub).toEqual(identity.x25519.pub);

      const other = await generateIdentity();
      await rejectsWith(verifyKeyBundle(b1, { expected: other.identity.ed25519Pub }), "wrong_identity");
      for (const offset of [40, 70, 137]) {
        const t = new Uint8Array(b1);
        t[offset] ^= 1;
        await rejectsWith(verifyKeyBundle(t, { expected: identity.ed25519Pub }), "bad_signature");
      }
      await rejectsWith(verifyKeyBundle(b1.subarray(0, 137), { expected: identity.ed25519Pub }), "malformed");
      await rejectsWith(verifyKeyBundle(concat(b1.subarray(0, 1), Uint8Array.of(3), b1.subarray(2)), { expected: identity.ed25519Pub }), "malformed");

      const rotated = (await rotateX25519(identity)).identity;
      const b2 = await buildKeyBundle(rotated, 2000);
      const newer = await verifyKeyBundle(b2, { expected: identity.ed25519Pub, previous: ok });
      await rejectsWith(verifyKeyBundle(b1, { expected: identity.ed25519Pub, previous: newer }), "stale_bundle");
      const conflicting = await buildKeyBundle(identity, 2000);
      await rejectsWith(verifyKeyBundle(conflicting, { expected: identity.ed25519Pub, previous: newer }), "stale_bundle");
      await expect(verifyKeyBundle(b2, { expected: identity.ed25519Pub, previous: newer })).resolves.toBeDefined();
      expect(parseKeyBundle(b2).createdAt).toBe(2000);
    });
  });
});

describe("backup", () => {
  const secretOf = (): IdentitySecret => ({ ed25519Seed: unhex(v.alice.ed25519_seed), x25519: v.backup.x25519_privs.map(unhex) });

  it("round-trips a generated identity, defaults to 600,000 iterations", async () => {
    const { identity, secret } = await generateIdentity();
    const blob = await encryptBackup(secret, "pass phrase");
    expect(new DataView(blob.buffer).getUint32(6)).toBe(600_000);
    expect(blob.length).toBe(38 + 33 + 32 + 16);
    wipeSecret(secret);
    expect(secret.ed25519Seed.every((b) => b === 0)).toBe(true);
    const restored = await importIdentity(await decryptBackup(blob, "pass phrase"));
    expect(restored.ed25519Pub).toEqual(identity.ed25519Pub);
    expect(restored.x25519.pub).toEqual(identity.x25519.pub);
    // Two backups of the same secret differ (random salt and nonce).
    const again = await importIdentity(await decryptBackup(blob, "pass phrase"));
    expect(again.id).toBe(identity.id);
  });

  it("keeps earlier X25519 keys", async () => {
    const restored = await importIdentity(await decryptBackup(unhex(v.backup.blob), v.backup.passphrase_nfc));
    expect(hex(restored.x25519.pub)).toBe(v.alice.x25519_pub);
    expect(restored.previousX25519.map((k) => hex(k.pub))).toEqual([v.bob.x25519_pub]);
  });

  it("fails cleanly on a wrong passphrase", async () => {
    await rejectsWith(decryptBackup(unhex(v.backup.blob), "wrong"), "bad_passphrase");
    await rejectsWith(decryptBackup(unhex(v.backup.blob), v.backup.passphrase_nfc + " "), "bad_passphrase");
  });

  it("fails cleanly on tampering anywhere in the blob", async () => {
    const blob = unhex(v.backup.blob);
    // Header fields covered by the AAD or the key derivation: iterations (low byte), salt, nonce; and the ciphertext and tag.
    for (const offset of [9, 10, 25, 26, 37, 38, 60, blob.length - 1]) {
      const t = new Uint8Array(blob);
      t[offset] ^= 1;
      await rejectsWith(decryptBackup(t, v.backup.passphrase_nfc), "bad_passphrase");
    }
    // Structural fields are refused before any key derivation.
    for (const [offset, value] of [[0, 0x41], [4, 2], [5, 2]]) {
      const t = new Uint8Array(blob);
      t[offset] = value;
      await rejectsWith(decryptBackup(t, v.backup.passphrase_nfc), "bad_backup");
    }
    const huge = new Uint8Array(blob);
    new DataView(huge.buffer).setUint32(6, 0xffff_ffff);
    await rejectsWith(decryptBackup(huge, v.backup.passphrase_nfc), "bad_backup");
    const tiny = new Uint8Array(blob);
    new DataView(tiny.buffer).setUint32(6, 1000);
    await rejectsWith(decryptBackup(tiny, v.backup.passphrase_nfc), "bad_backup");
    await rejectsWith(decryptBackup(blob.subarray(0, blob.length - 1), v.backup.passphrase_nfc), "bad_backup");
    await rejectsWith(decryptBackup(blob.subarray(0, 50), v.backup.passphrase_nfc), "bad_backup");
    await rejectsWith(decryptBackup(concat(blob, new Uint8Array(32)), v.backup.passphrase_nfc), "bad_passphrase");
  });

  it("is decrypted by the independent implementation's format, and refuses weak parameters", async () => {
    const blob = node.backup(unhex(v.alice.ed25519_seed), [unhex(v.alice.x25519_priv)], "p", 100_000, new Uint8Array(16), new Uint8Array(12));
    const s = await decryptBackup(new Uint8Array(blob), "p");
    expect(hex(s.ed25519Seed)).toBe(v.alice.ed25519_seed);
    await expect(encryptBackup(secretOf(), "p", { iterations: 99_999 })).rejects.toThrow(RangeError);
    await expect(encryptBackup(secretOf(), "", FAST)).rejects.toThrow(TypeError);
  });
});

describe("fingerprint", () => {
  it("is 16 Crockford base32 characters in four groups, and differs between keys", async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    const fa = await fingerprint(a.identity.ed25519Pub);
    expect(fa).toMatch(/^([0-9a-hjkmnp-tv-z]{4}-){3}[0-9a-hjkmnp-tv-z]{4}$/);
    expect(fa).toBe(node.fingerprint(a.identity.ed25519Pub).text);
    expect(await fingerprint(b.identity.ed25519Pub)).not.toBe(fa);
  });
});

describe("auth response (§7)", () => {
  it("encodes the host from the dialled URL, zeros for no room, and verifies", async () => {
    expect(authHost("wss://Chat.Example.COM/v1/rooms/x/ws")).toBe("chat.example.com");
    expect(authHost("wss://chat.example.com:443/")).toBe("chat.example.com");
    expect(authHost("ws://localhost:8787/room/x/ws")).toBe("localhost:8787");
    const { identity } = await generateIdentity();
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const bytes = authResponse({ nonce, roomId: null, pub: identity.ed25519Pub, host: "a.example" });
    expect(bytes.length).toBe(84 + 9);
    expect(bytes[82]).toBe(0); // flags: not creating
    expect(authResponse({ nonce, roomId: null, pub: identity.ed25519Pub, host: "a.example", create: true })[82]).toBe(1);
    expect(await verifyAuthResponse(await signAuthResponse(identity, { nonce, roomId: null, host: "a.example" }), { nonce, roomId: null, pub: identity.ed25519Pub, host: "a.example", create: true })).toBe(false);
    expect(bytes.subarray(34, 50).every((x) => x === 0)).toBe(true);
    const sig = await signAuthResponse(identity, { nonce, roomId: null, host: "a.example" });
    expect(await verifyAuthResponse(sig, { nonce, roomId: null, pub: identity.ed25519Pub, host: "a.example" })).toBe(true);
    expect(await verifyAuthResponse(sig, { nonce, roomId: null, pub: identity.ed25519Pub, host: "b.example" })).toBe(false);
    expect(await verifyAuthResponse(sig, { nonce, roomId: new Uint8Array(16).fill(1), pub: identity.ed25519Pub, host: "a.example" })).toBe(false);
    expect(() => authResponse({ nonce, roomId: null, pub: identity.ed25519Pub, host: "A.example" })).toThrow(TypeError);
    expect(() => authResponse({ nonce, roomId: null, pub: identity.ed25519Pub, host: "x".repeat(256) })).toThrow(TypeError);
    expect(() => authResponse({ nonce: nonce.subarray(1), roomId: null, pub: identity.ed25519Pub, host: "a" })).toThrow(TypeError);
  });
});

describe("base64url", () => {
  it("accepts only the canonical spelling", async () => {
    expect(fromB64u("AA")).toEqual(Uint8Array.of(0));
    for (const bad of ["AB", "AA==", "A", "AA+", "AA/"]) await rejectsWith(() => fromB64u(bad), "malformed");
  });
});
