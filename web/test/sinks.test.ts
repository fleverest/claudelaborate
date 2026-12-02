/**
 * The app never builds DOM from strings. Trusted Types enforces that in
 * Chromium only, so this test enforces it for every browser by reading the
 * source: no HTML sinks, no string-to-code, no web storage, nothing off-origin.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const SRC = fileURLToPath(new URL("../src", import.meta.url));
const files = readdirSync(SRC).filter((name) => name.endsWith(".ts"));
const code = (name: string): string =>
  readFileSync(join(SRC, name), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "") // block comments may name the things they forbid
    .replace(/^\s*\/\/.*$/gm, "");

const FORBIDDEN: [string, RegExp][] = [
  ["innerHTML / outerHTML", /\b(inner|outer)HTML\b/],
  ["insertAdjacentHTML", /\binsertAdjacentHTML\b/],
  ["document.write", /\bdocument\.write(ln)?\b/],
  ["eval", /\beval\s*\(/],
  ["new Function", /\bnew\s+Function\b/],
  ["string timers", /\bset(Timeout|Interval)\s*\(\s*["'`]/],
  ["DOMParser / createContextualFragment", /\b(DOMParser|createContextualFragment)\b/],
  ["srcdoc", /\bsrcdoc\b/],
  ["javascript: URLs", /javascript:/i],
  ["web storage", /\b(local|session)Storage\b/],
  ["cookies", /\bdocument\.cookie\b/],
  ["absolute URLs to other origins", /["'`]https?:\/\/(?!chat\.example)/],
];

describe("DOM and network sinks", () => {
  it("finds source files to check", () => {
    expect(files.length).toBeGreaterThan(8);
  });

  it.each(FORBIDDEN)("no %s anywhere in web/src", (_label, pattern) => {
    const hits = files.filter((name) => pattern.test(code(name)));
    expect(hits).toEqual([]);
  });

  it("sets href only through the checked helper", () => {
    const setters = files.filter((name) => name !== "dom.ts" && /\.href\s*=|setAttribute\(\s*["']href/.test(code(name)));
    expect(setters).toEqual([]);
  });
});
