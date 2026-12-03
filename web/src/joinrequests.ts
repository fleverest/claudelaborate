/**
 * Join requests in the web app (SPEC.md §6.5).
 *
 * Someone waiting to be added asks to join; the room's admins see the
 * request with its fingerprint and approve it. A request proves only that
 * some key asked: anyone with the room link can ask, and the server can show
 * requests that nobody you know made. So approving is a comparison: the
 * fingerprint on screen against the one the person gave you directly.
 */
import type { JoinRequestInfo } from "chat-client";
import { Role } from "chat-crypto";
import type { AppContext } from "./context.js";
import type { RoomController } from "./controller.js";
import { formatTime, h, replace } from "./dom.js";
import { ownKeyCard } from "./widgets.js";

/** For someone not yet a member: ask to join, then say which fingerprint to give an admin. */
export function askToJoinPanel(ctx: AppContext, controller: RoomController): HTMLElement {
  const panel = h("div", { class: "ask-to-join" });
  const status = h("div", { role: "status", aria: { live: "polite" } });

  const render = (): void => {
    const requested = controller.requested;
    if (requested) {
      replace(
        panel,
        h("p", { class: "ok" }, "Your request has been sent to the room's admins."),
        h("p", null, "Tell an admin of this room your fingerprint, so they approve the right request:"),
        h("p", { class: "fingerprint-large mono" }, requested.fingerprint),
        h(
          "p",
          { class: "hint" },
          `Asked at ${formatTime(requested.at)}. Keep this page open and it lets you in as soon as you are approved. Asking again replaces your request.`,
        ),
        h("p", null, button("Ask again")),
        status,
      );
    } else {
      replace(
        panel,
        h("p", null, "Ask to join, then tell an admin of this room your fingerprint. They approve your request, and this page lets you in."),
        h("p", null, button("Ask to join", "primary")),
        status,
        h(
          "details",
          null,
          h("summary", null, "Or send your key instead"),
          h("p", { class: "hint" }, "An admin can also add you by pasting your key into “Add someone”."),
          ownKeyCard(ctx),
        ),
      );
    }
  };

  function button(label: string, kind?: string): HTMLButtonElement {
    const el = h("button", { type: "button", class: kind }, label);
    el.addEventListener("click", async () => {
      el.disabled = true;
      status.textContent = "Sending your request…";
      try {
        await controller.requestToJoin();
        status.textContent = "";
        render();
      } catch (error) {
        const code = (error as { code?: string }).code;
        status.textContent =
          code === "no_room"
            ? "The server says this room does not exist. Check the link with whoever sent it."
            : code === "too_many_requests"
              ? "This room has too many pending requests. Ask an admin to clear some, then try again."
              : `The request did not go through (${code ?? (error as Error).message}). Try again.`;
        el.disabled = false;
      }
    });
    return el;
  }

  render();
  return panel;
}

/** For admins: the pending requests, each with approve and dismiss. Re-render whenever the controller changes. */
export function joinRequestsSection(ctx: AppContext, controller: RoomController, onDone: (message: string) => void): HTMLElement | null {
  const requests = controller.joinRequests;
  if (requests.length === 0) return null;
  return h(
    "section",
    { class: "dialog-section join-requests" },
    h("h3", null, `Requests to join (${requests.length})`),
    h(
      "p",
      { class: "hint" },
      "Anyone with the room link can ask, so these could be from anyone. Approve a request only if the person gave you its fingerprint themselves, and it matches exactly.",
    ),
    h("ul", { class: "requests" }, ...requests.map((request) => requestItem(ctx, controller, request, onDone))),
  );
}

function requestItem(ctx: AppContext, controller: RoomController, request: JoinRequestInfo, onDone: (message: string) => void): HTMLElement {
  const slot = h("div");
  const known = ctx.names.nickname(request.id);
  const approve = h("button", { type: "button", class: "primary small-btn" }, "Approve…");
  const dismiss = h("button", { type: "button", class: "small-btn" }, "Dismiss");

  approve.addEventListener("click", () => {
    if (slot.firstChild) return replace(slot);
    const role = h(
      "select",
      { id: `role-${request.id}` },
      h("option", { value: String(Role.MEMBER) }, "Member"),
      h("option", { value: String(Role.ADMIN) }, "Admin (can add and remove people)"),
    );
    const confirm = h("button", { type: "button", class: "primary" }, `Add ${request.fingerprint}`);
    const result = h("p", { role: "status" });
    confirm.addEventListener("click", async () => {
      confirm.disabled = true;
      try {
        await controller.approveRequest(request, Number(role.value));
        onDone(`Added ${request.fingerprint}. They will be let in within moments if their page is open.`);
      } catch (error) {
        result.textContent = `Could not add them: ${(error as Error).message}`;
        confirm.disabled = false;
      }
    });
    replace(
      slot,
      h(
        "div",
        { class: "confirm-box", role: "group", aria: { label: "Confirm approving this request" } },
        h("p", null, "Did the person give you this exact fingerprint, by a means you trust?"),
        h("p", { class: "fingerprint-large mono" }, request.fingerprint),
        h("p", null, h("label", { for: `role-${request.id}` }, "Add as "), role),
        h("p", { class: "row" }, confirm, h("button", { type: "button", on: { click: () => replace(slot) } }, "Cancel")),
        result,
      ),
    );
    confirm.focus();
  });

  dismiss.addEventListener("click", async () => {
    dismiss.disabled = true;
    try {
      await controller.dismissRequest(request.id);
      onDone(`Dismissed the request from ${request.fingerprint}.`);
    } catch (error) {
      dismiss.disabled = false;
      replace(slot, h("p", { class: "warn" }, `Could not dismiss: ${(error as Error).message}`));
    }
  });

  return h(
    "li",
    null,
    h(
      "div",
      { class: "member-row" },
      h(
        "span",
        { class: "member-name" },
        h("strong", { class: "mono" }, request.fingerprint),
        h("span", { class: "small" }, known ? `You call this key “${known}”. ` : "", `Asked ${formatTime(request.createdAt)}`),
      ),
      approve,
      dismiss,
    ),
    slot,
  );
}
