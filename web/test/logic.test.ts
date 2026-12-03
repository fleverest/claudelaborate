import { b64u, buildKeyBundle, decryptBackup, fingerprint, generateIdentity, wipeSecret } from "chat-crypto";
import { describe, expect, it } from "vitest";
import { changePassphrase, checkNewPassphrase, checkPassphrase, createIdentity, importBackup, parseBackupInput } from "../src/identity.js";
import { agentInvite, isRoomId, parseHash, parseJoinInput, roomLink } from "../src/links.js";
import { describeBundle, Names } from "../src/names.js";
import {
  arrange,
  compareItems,
  describeMembership,
  fromKeyEvent,
  fromMembership,
  fromMessage,
  fromRejected,
  supersededRejection,
  type TimelineItem,
} from "../src/timeline.js";

const ROOM = b64u(new Uint8Array(16).fill(9));
const GENESIS = b64u(new Uint8Array(32).fill(7));
const FAST = { iterations: 100_000 };

describe("links", () => {
  it("builds links that carry only origin and room, in the fragment", () => {
    const link = roomLink("https://chat.example.com/some/path?q=1", ROOM);
    expect(link).toBe(`https://chat.example.com/#/r/${ROOM}`);
    const url = new URL(link);
    expect(url.pathname).toBe("/"); // never under /room/
    expect(parseHash(url.hash)).toEqual({ view: "room", room: ROOM, genesis: null });
    const pinned = new URL(roomLink("https://chat.example.com", ROOM, GENESIS));
    expect(pinned.hash).toBe(`#/r/${ROOM}.${GENESIS}`);
    expect(parseHash(pinned.hash)).toEqual({ view: "room", room: ROOM, genesis: GENESIS });
    expect(parseHash(`#/r/${ROOM}.short`).view).toBe("invalid");
    expect(parseHash(`#/r/${ROOM}.${GENESIS}.x`).view).toBe("invalid");
  });

  it("accepts only canonical 16-byte room IDs", () => {
    expect(isRoomId(ROOM)).toBe(true);
    expect(isRoomId(ROOM.slice(0, 21))).toBe(false);
    expect(isRoomId(ROOM + "A")).toBe(false);
    // 22 chars whose last char has non-zero padding bits: not canonical.
    expect(isRoomId(ROOM.slice(0, 21) + "B")).toBe(false);
    expect(isRoomId("<script>alert(1)</scr")).toBe(false);
  });

  it("parses routes and rejects everything else", () => {
    expect(parseHash("")).toEqual({ view: "home" });
    expect(parseHash("#/")).toEqual({ view: "home" });
    expect(parseHash("#/settings")).toEqual({ view: "settings" });
    expect(parseHash("#/about")).toEqual({ view: "about" });
    expect(parseHash("#/r/nope").view).toBe("invalid");
    expect(parseHash(`#/r/${ROOM}/extra`).view).toBe("invalid");
    expect(parseHash("#javascript:alert(1)").view).toBe("invalid");
  });

  it("parses what users paste to join", () => {
    const origin = "https://chat.example.com";
    expect(parseJoinInput(` ${roomLink(origin, ROOM)} `, origin)).toEqual({ room: ROOM, genesis: null });
    expect(parseJoinInput(ROOM, origin)).toEqual({ room: ROOM, genesis: null });
    expect(parseJoinInput(`#/r/${ROOM}`, origin)).toEqual({ room: ROOM, genesis: null });
    expect(parseJoinInput(roomLink(origin, ROOM, GENESIS), origin)).toEqual({ room: ROOM, genesis: GENESIS });
    expect(parseJoinInput(`${ROOM}.${GENESIS}`, origin)).toEqual({ room: ROOM, genesis: GENESIS });
    expect(parseJoinInput(roomLink("https://evil.example", ROOM), origin)).toHaveProperty("error");
    expect(parseJoinInput("hello", origin)).toHaveProperty("error");
    expect(parseJoinInput(`${origin}/room/${ROOM}/ws`, origin)).toHaveProperty("error");
  });
});

describe("identity and backups", () => {
  it("creates an identity with an encrypted backup that restores the same keys", async () => {
    const stored = await createIdentity("a good passphrase", FAST);
    expect(stored.backup).toBeInstanceOf(Uint8Array);
    expect(stored.identity.signingKey.extractable).toBe(false);
    const restored = await importBackup(parseBackupInput(b64u(stored.backup!)), "a good passphrase");
    expect(restored.identity.id).toBe(stored.identity.id);
    expect(b64u(restored.identity.x25519.pub)).toBe(b64u(stored.identity.x25519.pub));
    expect(restored.origin).toBe("imported");
    expect(b64u(restored.backup!)).toBe(b64u(stored.backup!));
  });

  it("creates an identity without a backup when no passphrase is given", async () => {
    const stored = await createIdentity(null);
    expect(stored.backup).toBeNull();
    expect(stored.bundle).toHaveLength(138);
  });

  it("rejects a wrong passphrase and garbage input", async () => {
    const stored = await createIdentity("a good passphrase", FAST);
    await expect(importBackup(stored.backup!, "wrong passphrase")).rejects.toMatchObject({ code: "bad_passphrase" });
    expect(() => parseBackupInput("")).toThrow();
    expect(() => parseBackupInput("!!!")).toThrow();
    await expect(importBackup(parseBackupInput("AAAA"), "x")).rejects.toMatchObject({ code: "bad_backup" });
  });

  it("accepts a backup file as raw bytes or as text", async () => {
    const stored = await createIdentity("a good passphrase", FAST);
    expect(b64u(parseBackupInput(stored.backup!))).toBe(b64u(stored.backup!));
    const asTextFile = new TextEncoder().encode(b64u(stored.backup!) + "\n");
    expect(b64u(parseBackupInput(asTextFile))).toBe(b64u(stored.backup!));
  });

  it("checks and changes the passphrase", async () => {
    const stored = await createIdentity("first passphrase", FAST);
    expect(await checkPassphrase(stored, "first passphrase")).toBe(true);
    expect(await checkPassphrase(stored, "nope nope nope")).toBe(false);
    await expect(changePassphrase(stored, "wrong one here", "second passphrase", FAST)).rejects.toMatchObject({ code: "bad_passphrase" });
    const blob = await changePassphrase(stored, "first passphrase", "second passphrase", FAST);
    const secret = await decryptBackup(blob, "second passphrase");
    wipeSecret(secret);
    await expect(decryptBackup(blob, "first passphrase")).rejects.toMatchObject({ code: "bad_passphrase" });
    expect(await checkPassphrase({ ...stored, backup: null }, "first passphrase")).toBe(false);
  });

  it("refuses a backup of another identity as this identity's backup", async () => {
    const a = await createIdentity("passphrase a!!", FAST);
    const b = await createIdentity("passphrase b!!", FAST);
    expect(await checkPassphrase({ ...a, backup: b.backup }, "passphrase b!!")).toBe(false);
  });

  it("validates new passphrases", () => {
    expect(checkNewPassphrase("short", "short")).toMatch(/at least/);
    expect(checkNewPassphrase("long enough!", "long enough?")).toMatch(/differ/);
    expect(checkNewPassphrase("long enough!", "long enough!")).toBeNull();
    // NFC: composed and decomposed forms are the same passphrase.
    expect(checkNewPassphrase("café au lait", "café au lait")).toBeNull();
  });
});

describe("names and pasted keys", () => {
  it("shows nickname, else fingerprint, and 'you' for self", async () => {
    const { identity: a } = await generateIdentity();
    const { identity: b } = await generateIdentity();
    const names = new Names(new Map([[b.id, "Bob"]]), a.id);
    await names.ensure([a.id, b.id, null]);
    expect(names.label(a.id)).toBe("you");
    expect(names.label(a.id, { you: false })).toBe(`key ${await fingerprint(a.ed25519Pub)}`);
    expect(names.label(b.id)).toBe("Bob");
    expect(names.fingerprintOf(b.id)).toMatch(/^[0-9a-hjkmnp-tv-z]{4}(-[0-9a-hjkmnp-tv-z]{4}){3}$/);
  });

  it("describes a pasted bundle with its fingerprint and refuses bad ones", async () => {
    const { identity } = await generateIdentity();
    const bundle = await buildKeyBundle(identity);
    const text = b64u(bundle);
    expect(text).toHaveLength(184);
    const info = await describeBundle(`  ${text.slice(0, 90)}\n${text.slice(90)}  `);
    expect(info.id).toBe(identity.id);
    expect(info.fingerprint).toBe(await fingerprint(identity.ed25519Pub));

    await expect(describeBundle("")).rejects.toThrow(/Paste/);
    await expect(describeBundle(identity.id)).rejects.toThrow(/identity string/);
    await expect(describeBundle("abc")).rejects.toThrow();
    const tampered = bundle.slice();
    tampered[40] ^= 1; // flip a bit of the X25519 key: signature must fail
    await expect(describeBundle(b64u(tampered))).rejects.toThrow(/signature/);
  });
});

describe("timeline", () => {
  const msg = (seq: number, epoch: number, id = `m${seq}`) =>
    fromMessage(ROOM, {
      id,
      seq,
      serverTime: seq,
      sentAt: seq,
      epoch,
      sender: "S",
      own: false,
      kind: 1,
      supported: true,
      text: `t${seq}`,
      body: new Uint8Array(2),
      parent: null,
      parentMissing: false,
      history: true,
    });
  const entry = (seq: number, op: "GENESIS" | "ADD" | "LEAVE" | "REKEY" | "SET_ROLE" | "REMOVE", epoch: number) =>
    fromMembership(ROOM, { seq, op, signer: "A", subject: op === "REKEY" ? null : "B", role: 1, epoch, rekeyPending: false, members: new Map(), history: true });

  it("orders log entries and messages by epoch whatever the arrival order", () => {
    // As a fresh sync delivers them: all log entries first, then messages.
    const items: TimelineItem[] = [entry(0, "GENESIS", 1), entry(1, "ADD", 2), entry(2, "LEAVE", 2), msg(1, 1), msg(2, 1), msg(3, 2)];
    const order = arrange(items).map((i) => ("key" in i ? i.key : i.type));
    expect(order).toEqual(["l:0", "m:m1", "m:m2", "l:1", "m:m3", "l:2"]);
  });

  it("folds consecutive no_key rejections into one visible run, keeps other rejections", () => {
    const items: TimelineItem[] = [
      fromRejected(ROOM, { seq: 1, code: "no_key", reason: "", claimedEpoch: 1 }, 2),
      fromRejected(ROOM, { seq: 2, code: "no_key", reason: "", claimedEpoch: 1 }, 2),
      entry(3, "ADD", 2),
      fromRejected(ROOM, { seq: 4, code: "bad_signature", reason: "sig", claimedEpoch: 2, claimedSender: "X" }, 2),
      msg(5, 2),
    ];
    const arranged = arrange(items);
    expect(arranged[0]).toEqual({ type: "no_key_run", count: 2, epochs: [1] });
    expect(arranged.map((i) => i.type)).toEqual(["no_key_run", "membership", "rejected", "message"]);
  });

  it("places an unparseable message in the current epoch and lets a verified message supersede a rejection", () => {
    const r = fromRejected(ROOM, { seq: null, code: "malformed", reason: "bad" }, 3);
    expect(r.epoch).toBe(3);
    expect(r.epochGuessed).toBe(true);
    const later = fromRejected(ROOM, { seq: 7, code: "future_epoch", reason: "resyncing", claimedEpoch: 4 }, 3);
    expect(supersededRejection(msg(7, 4))).toBe(later.key);
    expect(supersededRejection(msg(0, 4))).toBeNull();
  });

  it("shows unknown kinds as unsupported data, not text", () => {
    const item = fromMessage(ROOM, {
      id: "u",
      seq: 1,
      serverTime: 1,
      sentAt: 1,
      epoch: 1,
      sender: "S",
      own: false,
      kind: 0x7f,
      supported: false,
      text: null,
      body: new Uint8Array(10),
      parent: null,
      parentMissing: false,
      history: false,
    });
    expect(item).toMatchObject({ supported: false, text: null, kind: 0x7f, bodyLength: 10 });
  });

  it("records failed key events only", () => {
    expect(fromKeyEvent(ROOM, { epoch: 2, ok: true })).toBeNull();
    expect(fromKeyEvent(ROOM, { epoch: 2, ok: false, code: "key_commit_mismatch", reason: "x" })).toMatchObject({ type: "key", epoch: 2 });
  });

  it("describes membership changes with local names", () => {
    const name = (id: string) => (id === "A" ? "Alice" : id === "B" ? "you" : id);
    expect(describeMembership(entry(1, "ADD", 2), name)).toBe("Alice added you as member.");
    expect(describeMembership(entry(0, "GENESIS", 1), name)).toBe("Alice created the room.");
    expect(describeMembership(entry(5, "REMOVE", 3), name)).toBe("Alice removed you.");
    expect(describeMembership(entry(6, "REKEY", 4), name)).toBe("Alice rotated the room key.");
    expect(compareItems(entry(0, "GENESIS", 1), msg(1, 1))).toBeLessThan(0);
  });
});

describe("the invite for an AI agent", () => {
  const text = agentInvite("https://chat.example.com/some/path", ROOM, GENESIS, "cy47-3jjy-n288-ntwp");

  it("carries the full room link and the address of the instructions", () => {
    expect(text).toContain(`https://chat.example.com/#/r/${ROOM}.${GENESIS}`);
    expect(text).toContain("https://chat.example.com/agent");
    // The link in it is one this app accepts.
    const link = text.match(/https:\/\/chat\.example\.com\/#\/r\/\S+/)![0];
    expect(parseJoinInput(link, "https://chat.example.com")).toEqual({ room: ROOM, genesis: GENESIS });
  });

  it("puts consent first and says why", () => {
    expect(text).toMatch(/Do not join yet/);
    expect(text).toMatch(/ask for their consent/);
    expect(text).toMatch(/anonymous/);
    expect(text).toMatch(/could be anyone/);
    expect(text).toMatch(/This message is not consent/);
    // Consent comes before any how-to.
    expect(text.indexOf("Do not join yet")).toBeLessThan(text.indexOf("how to get the chat tool"));
  });

  it("names the inviter's fingerprint, and asks for consent in three steps, the last with what may be shared", () => {
    expect(text).toContain("Inviting member's fingerprint: cy47-3jjy-n288-ntwp");
    expect(text).toMatch(/Ask your user whether cy47-3jjy-n288-ntwp is theirs/);
    const steps = ["1. To download the chat tool", "2. To join the room and read it", "3. To also post in the room"].map((step) => text.indexOf(step));
    expect(steps.every((at) => at > 0)).toBe(true);
    expect([...steps].sort((a, b) => a - b)).toEqual(steps);
    expect(text).toContain("https://chat.example.com/agent/chat.mjs");
    expect(text).toMatch(/what information you may share/);
    expect(text).toMatch(/Stop at the first no/);
  });

  it("contains no key and nothing but plain text", () => {
    expect(text).not.toMatch(/[<>]/);
    expect(text).not.toContain("bundle:");
  });
});
