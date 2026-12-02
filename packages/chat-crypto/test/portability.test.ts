/**
 * Evidence that src runs unchanged in browsers, Node and Workers: it
 * typechecks with no Node types (once with DOM typings, once with only the
 * Workers runtime typings), and it imports nothing and names no Node-only or
 * DOM-only global.
 */
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";

const root = new URL("../", import.meta.url);
const tsc = createRequire(import.meta.url).resolve("typescript/bin/tsc");

describe("portability of src", () => {
  for (const config of ["tsconfig.json", "tsconfig.workers.json"]) {
    it(`typechecks with ${config} (no @types/node)`, () => {
      const parsed = JSON.parse(readFileSync(new URL(config, root), "utf8").replace(/^\s*\/\/.*$/gm, ""));
      expect(parsed.compilerOptions.types).toEqual([]);
      execFileSync(process.execPath, [tsc, "-p", config], { cwd: root, stdio: "pipe" });
    }, 60_000);
  }

  it("imports only its own modules and uses no Node or DOM globals", () => {
    const dir = new URL("src/", root);
    const forbidden = /\b(Buffer|process|require|__dirname|globalThis\.process|window|document|localStorage|indexedDB|fetch|WebSocket|XMLHttpRequest|setTimeout)\b/;
    for (const file of readdirSync(dir)) {
      const source = readFileSync(new URL(file, dir), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
      for (const match of source.matchAll(/from\s+"([^"]+)"/g)) expect(match[1], file).toMatch(/^\.\/[a-z0-9]+\.js$/);
      expect(source, file).not.toMatch(/import\(/);
      expect(source.match(forbidden)?.[0], file).toBeUndefined();
    }
  });
});
