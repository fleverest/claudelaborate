import { chmod, mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { b64u, buildKeyBundle, fingerprint, generateIdentity, verifyKeyBundle } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { createKeyFile, KeyFileError, loadKeyFile, readPublicParts } from "../src/index.js";

const tempDir = () => mkdtemp(join(tmpdir(), "agent-key-"));

describe("key file", () => {
  it("creates an identity file with mode 0600 in a 0700 directory, and loads it back", async () => {
    const dir = join(await tempDir(), "home");
    const path = join(dir, "identity.json");
    const created = await createKeyFile(path);
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    expect((await stat(dir)).mode & 0o777).toBe(0o700);

    const json = JSON.parse(await readFile(path, "utf8"));
    expect(json).toMatchObject({ type: "claudelaborate-agent-identity", version: 1, id: created.id, secret: { protection: "none" } });

    const loaded = await loadKeyFile(path);
    expect(loaded.id).toBe(created.id);
    expect(loaded.bundleText).toBe(created.bundleText);
    expect(loaded.bundleText).toHaveLength(184);
    expect(loaded.fingerprint).toBe(await fingerprint(loaded.identity.ed25519Pub));
    await verifyKeyBundle(loaded.bundle, { expected: loaded.identity.ed25519Pub });
    // The private keys are non-extractable CryptoKeys.
    expect(loaded.identity.signingKey.extractable).toBe(false);

    const pub = await readPublicParts(path);
    expect(pub).toMatchObject({ id: created.id, fingerprint: created.fingerprint, protection: "none" });
  });

  it("refuses to overwrite an existing file unless asked", async () => {
    const path = join(await tempDir(), "identity.json");
    const first = await createKeyFile(path);
    await expect(createKeyFile(path)).rejects.toMatchObject({ code: "exists" });
    const second = await createKeyFile(path, { overwrite: true });
    expect(second.id).not.toBe(first.id);
  });

  it("refuses a key file that group or others can read", async () => {
    const path = join(await tempDir(), "identity.json");
    await createKeyFile(path);
    await chmod(path, 0o644);
    await expect(loadKeyFile(path)).rejects.toMatchObject({ code: "insecure_permissions" });
    await expect(loadKeyFile(path, { allowInsecurePermissions: true })).resolves.toBeDefined();
  });

  it("stores a passphrase-protected identity as a SPEC §13 backup", async () => {
    const path = join(await tempDir(), "identity.json");
    const created = await createKeyFile(path, { passphrase: "correct horse", iterations: 100_000 });
    const json = JSON.parse(await readFile(path, "utf8"));
    expect(json.secret.protection).toBe("passphrase");
    expect(new TextDecoder().decode(Buffer.from(json.secret.backup, "base64url").subarray(0, 4))).toBe("CLBK");
    expect(JSON.stringify(json)).not.toContain("ed25519_seed");

    await expect(loadKeyFile(path)).rejects.toMatchObject({ code: "passphrase_required" });
    await expect(loadKeyFile(path, { passphrase: "wrong" })).rejects.toMatchObject({ code: "bad_passphrase" });
    expect((await loadKeyFile(path, { passphrase: "correct horse" })).id).toBe(created.id);
    // Public parts stay readable without it.
    expect((await readPublicParts(path)).protection).toBe("passphrase");
  });

  it("detects a bundle that does not belong to the private keys", async () => {
    const path = join(await tempDir(), "identity.json");
    await createKeyFile(path);
    const json = JSON.parse(await readFile(path, "utf8"));
    const { identity: other } = await generateIdentity();
    // Same Ed25519 key is impossible to fake; a validly signed bundle of another identity fails the identity check.
    json.bundle = b64u(await buildKeyBundle(other));
    await writeFile(path, JSON.stringify(json), { mode: 0o600 });
    await expect(loadKeyFile(path)).rejects.toThrow();
  });

  it("reports a missing or malformed file", async () => {
    const dir = await tempDir();
    await expect(loadKeyFile(join(dir, "nope.json"))).rejects.toBeInstanceOf(KeyFileError);
    const bad = join(dir, "bad.json");
    await writeFile(bad, "{}", { mode: 0o600 });
    await expect(loadKeyFile(bad)).rejects.toMatchObject({ code: "malformed" });
  });
});
