/**
 * Evidence that src runs unchanged in browsers and Node 22+: it typechecks
 * with DOM typings and no Node types, and with only the Workers typings; it
 * imports nothing but its own modules and chat-crypto; and it names no
 * Node-only global or module.
 */
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { MemoryStore } from "../../src/index.js";

const root = new URL("../../", import.meta.url);
const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");

describe("portability of src", () => {
  for (const config of ["tsconfig.json", "tsconfig.workers.json"]) {
    it(`typechecks with ${config} (no @types/node)`, () => {
      const parsed = JSON.parse(readFileSync(new URL(config, root), "utf8").replace(/^\s*\/\/.*$/gm, ""));
      expect(parsed.compilerOptions.types).toEqual([]);
      execFileSync(process.execPath, [tsc, "-p", config], { cwd: root, stdio: "pipe" });
    });
  }

  it("imports only its own modules and chat-crypto, and uses no Node-only or DOM-only globals", () => {
    const dir = new URL("src/", root);
    const forbidden =
      /\b(Buffer|process|require|module\.exports|__dirname|__filename|global\.|window|document|localStorage|sessionStorage|indexedDB|navigator|XMLHttpRequest|setImmediate)\b/;
    for (const file of readdirSync(dir)) {
      const source = readFileSync(new URL(file, dir), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
      for (const match of source.matchAll(/from\s+"([^"]+)"/g)) expect(match[1], file).toMatch(/^(\.\/[a-z0-9]+\.js|chat-crypto)$/);
      expect(source, file).not.toMatch(/import\(|node:/);
      expect(source.match(forbidden)?.[0], file).toBeUndefined();
    }
  });
});

describe("MemoryStore", () => {
  it("round-trips state and returns copies", () => {
    const store = new MemoryStore();
    const hash = new Uint8Array(32).fill(7);
    store.setPinnedHead({ seq: 3, hash });
    hash[0] = 0;
    expect(store.getPinnedHead()).toEqual({ seq: 3, hash: new Uint8Array(32).fill(7) });
    store.markSeen("abc");
    expect(store.hasSeen("abc")).toBe(true);
    expect(store.hasSeen("abd")).toBe(false);
    store.setCursor({ seq: 9, lastMsgId: "abc" });
    expect(store.getCursor()).toEqual({ seq: 9, lastMsgId: "abc" });
    const bundle = new Uint8Array(138).fill(1);
    store.putBundle(bundle);
    store.putBundle(bundle.slice());
    expect(store.getBundles()).toHaveLength(1);
  });
});
