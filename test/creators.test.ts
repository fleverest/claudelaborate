import { describe, expect, it } from "vitest";
import { fingerprintOf, mayCreateRooms } from "../src/creators";

const key = new Uint8Array(32).fill(7);

describe("mayCreateRooms", () => {
  it("is open when unset or *, closed when empty, and otherwise checks the list", async () => {
    const print = await fingerprintOf(key);
    expect(print).toMatch(/^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){3}$/);
    expect(await mayCreateRooms(undefined, key)).toBe(true);
    expect(await mayCreateRooms("*", key)).toBe(true);
    expect(await mayCreateRooms("", key)).toBe(false);
    expect(await mayCreateRooms(" , ", key)).toBe(false);
    expect(await mayCreateRooms("0000-0000-0000-0000", key)).toBe(false);
    expect(await mayCreateRooms(`0000-0000-0000-0000, ${print.toUpperCase()}`, key)).toBe(true);
    expect(await mayCreateRooms(`0000-0000-0000-0000\n${print}`, key)).toBe(true);
  });
});
