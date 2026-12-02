import { b64u } from "chat-crypto";
import { MAX_NICKNAME } from "./appstore.js";
import type { AppContext } from "./context.js";
import { copyText, field, h } from "./dom.js";

/** The user's own key bundle: what they send to an admin to be added (SPEC §3). */
export function ownKeyCard(ctx: AppContext, intro?: string): HTMLElement {
  const stored = ctx.stored!;
  const bundleText = b64u(stored.bundle);
  const area = h("textarea", { readonly: true, rows: 4, spellcheck: false, class: "mono", value: bundleText });
  area.addEventListener("focus", () => area.select());
  const result = h("span", { class: "copy-result", role: "status" });
  const copy = h(
    "button",
    {
      type: "button",
      on: {
        click: async () => {
          const ok = await copyText(bundleText);
          if (!ok) area.select();
          result.textContent = ok ? "Copied." : "Copy failed: the key is selected, copy it with your keyboard.";
        },
      },
    },
    "Copy my key",
  );
  return h(
    "div",
    { class: "keycard" },
    intro ? h("p", null, intro) : null,
    field("My key (key bundle)", area, "This is public. It contains your signing key and the key that room keys are wrapped to, signed together. It carries no secret."),
    h("p", { class: "row" }, copy, result),
    h("p", null, "My fingerprint: ", h("strong", { class: "mono fp" }, ctx.names.fingerprintOf(stored.identity.id))),
    h("p", { class: "hint" }, "Tell the admin your fingerprint over a channel they can trust (in person, a call). They should see the same fingerprint when they paste your key."),
  );
}

/** A small inline form to set or clear the local nickname for an identity. */
export function nicknameEditor(ctx: AppContext, id: string, onDone?: () => void): HTMLElement {
  const input = h("input", { type: "text", maxlength: MAX_NICKNAME, autocomplete: "off", value: ctx.names.nickname(id) ?? "" });
  const form = h(
    "form",
    {
      class: "inline-form",
      on: {
        submit: async (event) => {
          event.preventDefault();
          await ctx.setNickname(id, input.value);
          ctx.announce(input.value.trim() ? "Nickname saved." : "Nickname removed.");
          onDone?.();
        },
      },
    },
    field(`Nickname for key ${ctx.names.fingerprintOf(id)}`, input, "Stored only in this browser. Never sent to the server or to anyone else. Leave empty to remove."),
    h("button", { type: "submit" }, "Save nickname"),
  );
  return form;
}

/** Full identity string, for comparing out of band (SPEC §12: fingerprints are for recognition only). */
export function identityDetails(ctx: AppContext, id: string): HTMLElement {
  return h(
    "details",
    { class: "idtails" },
    h("summary", null, "Full key"),
    h("p", { class: "mono break" }, id),
    h("p", { class: "hint" }, "To be sure a key is someone's, compare this full identity string with them, not just the fingerprint."),
    h("p", null, "Fingerprint: ", h("span", { class: "mono" }, ctx.names.fingerprintOf(id))),
  );
}
