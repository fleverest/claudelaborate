import { describe, expect, it } from "vitest";
import { client, person, roomWith, until, texts } from "./harness";
import { newRoomId } from "../../src/index.js";

describe("smoke", () => {
  it("creates a room and sends", async () => {
    const alice = await person("alice");
    const a = client(alice, newRoomId());
    await a.session.create();
    expect(a.session.state).toBe("ready");
    expect(a.session.epoch).toBe(1);
    expect([...a.session.members]).toEqual([[alice.identity.id, 2]]);
    const sent = await a.session.sendText("hello");
    expect(sent.own).toBe(true);
    expect(texts(a)).toEqual(["hello"]);
    a.session.close();
  });

  it("two members exchange messages", async () => {
    const [alice, bob] = await Promise.all([person("alice"), person("bob")]);
    const { admin: a, others: [b] } = await roomWith(alice, [bob]);
    const m1 = await a.session.sendText("hi bob");
    await until(() => b.messages.find((m) => m.text === "hi bob"));
    await b.session.sendText("hi alice");
    const got = await until(() => a.messages.find((m) => m.text === "hi alice"));
    expect(got.sender).toBe(bob.identity.id);
    expect(got.parent).toBe(m1.id);
    expect(got.parentMissing).toBe(false);
  });
});
