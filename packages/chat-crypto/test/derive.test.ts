/**
 * The public key worked out from private key bytes alone (identity.ts), which
 * restoring a backup relies on. Firefox cannot export it, so it is computed;
 * here it is checked against keys the platform generated itself.
 */
import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { derivePublicKey } from "../src/identity.js";

const raw = (key: ReturnType<typeof generateKeyPairSync>["privateKey"], part: "d" | "x") =>
  new Uint8Array(Buffer.from(key.export({ format: "jwk" })[part] as string, "base64url"));

describe("public keys from private bytes", () => {
  for (const algorithm of ["ed25519", "x25519"] as const) {
    it(`matches the platform's ${algorithm} public key, for many keys`, async () => {
      for (let i = 0; i < 40; i++) {
        const { privateKey } = generateKeyPairSync(algorithm as "ed25519");
        const derived = await derivePublicKey(raw(privateKey, "d"), algorithm === "ed25519" ? "Ed25519" : "X25519");
        expect(Buffer.from(derived).toString("hex")).toBe(Buffer.from(raw(privateKey, "x")).toString("hex"));
      }
    });
  }

  it("refuses the wrong length", async () => {
    await expect(derivePublicKey(new Uint8Array(31), "Ed25519")).rejects.toThrow(TypeError);
  });
});
