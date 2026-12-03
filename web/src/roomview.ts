import { Kind, Role } from "chat-crypto";
import { MAX_LABEL, type RoomRecord } from "./appstore.js";
import type { AppContext } from "./context.js";
import { RoomController } from "./controller.js";
import { copyText, field, formatTime, h, replace } from "./dom.js";
import { agentInvite, roomLink } from "./links.js";
import { type BundleInfo, describeBundle } from "./names.js";
import { arrange, describeMembership, describeRejection, type NoKeyRun, roleName, type TimelineItem } from "./timeline.js";
import { identityDetails, nicknameEditor, ownKeyCard } from "./widgets.js";

const PHASE_TEXT: Record<string, string> = {
  starting: "Opening…",
  locked: "Open in another tab",
  connecting: "Connecting…",
  ready: "Connected",
  reconnecting: "Reconnecting…",
  waiting: "Waiting to be added",
  offline: "Offline, retrying…",
  removed: "No longer a member",
  failed: "Stopped",
  closed: "Closed",
};

export interface RoomView {
  element: HTMLElement;
  dispose(): void;
}

export function roomView(ctx: AppContext, record: RoomRecord): RoomView {
  const stored = ctx.stored!;
  const controller = new RoomController({
    app: ctx.app,
    stored,
    room: record.room,
    serverUrl: ctx.serverUrl,
    create: record.status === "creating",
    genesis: record.genesis ?? null,
  });
  const names = ctx.names;
  // The link gains the room's genesis hash as soon as the log is verified (straight away for a room joined by link).
  const currentLink = (): string => roomLink(ctx.serverUrl, record.room, controller.genesis);
  const linkText = h("span", { class: "mono break" }, currentLink());

  // ---- static skeleton
  const heading = h("h1", { tabindex: -1, dir: "auto" }, record.label || "Room");
  const phaseEl = h("span", { class: "phase" });
  const statusPanel = h("div", { class: "room-status" });
  const timeline = h("ol", { class: "timeline", aria: { label: "Conversation" } });
  const timelineWrap = h("section", { class: "timeline-wrap", aria: { label: "Messages" } }, timeline);
  const messageInput = h("textarea", { rows: 2, maxlength: 20_000, placeholder: "Write a message", dir: "auto" });
  const sendButton = h("button", { type: "submit" }, "Send");
  const composerNote = h("p", { class: "hint", id: "composer-note" });
  messageInput.setAttribute("aria-describedby", "composer-note");
  const composer = h(
    "form",
    { class: "composer", on: { submit: (event) => (event.preventDefault(), void send()) } },
    h("label", { for: "msg-input", class: "visually-hidden" }, "Message"),
    messageInput,
    sendButton,
    composerNote,
  );
  messageInput.id = "msg-input";
  messageInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      void send();
    }
  });
  const memberList = h("ul", { class: "members" });
  const addSection = h("section", { class: "add-member", hidden: true });
  const membersPanel = h(
    "details",
    { class: "panel" },
    h("summary", null, "Members and adding people"),
    h("p", { class: "hint" }, "Taken from the membership log as verified by this browser, not from the server's say-so."),
    memberList,
    addSection,
  );

  // Room details: local label and link.
  const labelInput = h("input", { type: "text", maxlength: MAX_LABEL, value: record.label, autocomplete: "off" });
  const linkResult = h("span", { role: "status", class: "copy-result" });
  const detailsPanel = h(
    "details",
    { class: "panel" },
    h("summary", null, "Room link and local name"),
    h("p", null, "Room link: ", linkText),
    h(
      "p",
      { class: "row" },
      h(
        "button",
        {
          type: "button",
          on: {
            click: async () => {
              linkResult.textContent = (await copyText(currentLink())) ? "Link copied." : "Copy failed; select the link above.";
            },
          },
        },
        "Copy room link",
      ),
      h(
        "button",
        {
          type: "button",
          on: {
            click: async () => {
              if (!controller.genesis) {
                linkResult.textContent = "The room is not ready yet; try again in a moment.";
                return;
              }
              const text = agentInvite(ctx.serverUrl, record.room, controller.genesis);
              linkResult.textContent = (await copyText(text)) ? "Invite for an AI agent copied." : "Copy failed.";
            },
          },
        },
        "Copy invite for an AI agent",
      ),
      linkResult,
    ),
    h(
      "p",
      { class: "hint" },
      "The invite for an AI agent is the room link with a short note for the agent: what the link is, where its instructions are, and that it must brief the person it works for and get their consent before joining, because the members of a room are anonymous to it. The agent still has to be added by an admin, like anyone else.",
    ),
    h("p", { class: "hint" }, "The link holds this server's address, the room ID and a fingerprint of the room's first entry, never a key. The fingerprint lets the person who opens it check that the server shows them this room and not another. Anyone with the link can ask to join; only an admin can add them."),
    record.joinedUnpinned
      ? h(
          "p",
          { class: "warn" },
          "You joined this room from a link without that fingerprint, so this app could not check that the server showed you the room your contact meant. Compare the member list with them over another channel.",
        )
      : null,
    h(
      "form",
      {
        class: "inline-form",
        on: {
          submit: async (event) => {
            event.preventDefault();
            const next = await ctx.app.updateRoom(record.room, { label: labelInput.value });
            if (next) {
              record.label = next.label;
              heading.textContent = next.label || "Room";
              ctx.announce("Room name saved on this device.");
            }
          },
        },
      },
      field("Local name for this room", labelInput, "Only stored in this browser. Rooms have no names in the protocol."),
      h("button", { type: "submit" }, "Save name"),
    ),
  );

  const element = h(
    "div",
    { class: "room" },
    h("div", { class: "room-head" }, heading, phaseEl),
    h("p", { class: "mono small break" }, `Room ${record.room}`),
    statusPanel,
    timelineWrap,
    composer,
    membersPanel,
    detailsPanel,
  );

  // ---- add member flow
  let pending: BundleInfo | null = null;
  const bundleInput = h("textarea", { rows: 4, spellcheck: false, class: "mono", autocomplete: "off" });
  const checkResult = h("div", { class: "check-result", aria: { live: "polite" } });
  const roleSelect = h("select", null, h("option", { value: String(Role.MEMBER) }, "Member"), h("option", { value: String(Role.ADMIN) }, "Admin (can add and remove people)"));
  const checkForm = h(
    "form",
    { on: { submit: (event) => (event.preventDefault(), void checkBundle()) } },
    h("h2", null, "Add someone"),
    field("Their key (paste what they sent you)", bundleInput, "The 184-character key their app shows under “My key”."),
    h("button", { type: "submit" }, "Check key"),
  );
  replace(addSection, checkForm, checkResult);

  async function checkBundle(): Promise<void> {
    pending = null;
    replace(checkResult);
    let info: BundleInfo;
    try {
      info = await describeBundle(bundleInput.value);
    } catch (error) {
      replace(checkResult, h("p", { class: "error", role: "alert" }, (error as Error).message));
      return;
    }
    await names.ensure([info.id]);
    if (info.id === stored.identity.id) {
      replace(checkResult, h("p", { class: "error", role: "alert" }, "That is your own key."));
      return;
    }
    if (controller.members.has(info.id)) {
      replace(checkResult, h("p", { class: "error", role: "alert" }, `That key is already a member (${names.label(info.id)}).`));
      return;
    }
    pending = info;
    const nick = names.nickname(info.id);
    const nickInput = h("input", { type: "text", autocomplete: "off", maxlength: 64, value: nick ?? "" });
    const confirm = h("button", { type: "button", class: "primary", on: { click: () => void doAdd(nickInput.value) } }, `Add key ${info.fingerprint}`);
    replace(
      checkResult,
      h(
        "div",
        { class: "confirm-box", role: "group", aria: { label: "Confirm adding this key" } },
        h("p", null, "Fingerprint of the pasted key:"),
        h("p", { class: "mono fp big" }, info.fingerprint),
        nick ? h("p", null, "You already call this key ", h("strong", { dir: "auto" }, nick), ".") : h("p", null, "You have no nickname for this key."),
        h(
          "p",
          { class: "warn" },
          "A key proves nothing about who it belongs to. Before adding it, check this fingerprint with the person over a channel you trust: in person, by phone, or in a chat you know is theirs. Anyone who gets a key added can read every message from now on.",
        ),
        identityDetails(ctx, info.id),
        field("Role", roleSelect),
        field("Nickname (optional, stored only here)", nickInput),
        h("p", { class: "row" }, confirm, h("button", { type: "button", on: { click: () => (replace(checkResult), (pending = null), bundleInput.focus()) } }, "Cancel")),
      ),
    );
    confirm.focus();
  }

  async function doAdd(nickname: string): Promise<void> {
    const info = pending;
    if (!info) return;
    pending = null;
    replace(checkResult, h("p", null, "Adding…"));
    try {
      if (nickname.trim()) {
        await ctx.setNickname(info.id, nickname);
        nicknamesChanged();
      }
      await controller.addMember(info.bytes, info.id, Number(roleSelect.value));
      bundleInput.value = "";
      replace(
        checkResult,
        h("p", { class: "ok", role: "status" }, `Added ${names.label(info.id)}. If they have this room open, their app will let them in within about 15 seconds; otherwise when they next open the link.`),
      );
    } catch (error) {
      replace(checkResult, h("p", { class: "error", role: "alert" }, `Could not add: ${(error as Error).message}`));
    }
  }

  async function doMakeAdmin(id: string, slot: HTMLElement): Promise<void> {
    replace(slot, h("p", null, "Making admin…"));
    try {
      await controller.makeAdmin(id);
      // On success the member list re-renders (the role changed), which clears this slot.
      ctx.announce(`${names.label(id)} is now an admin.`);
    } catch (error) {
      replace(slot, h("p", { class: "error", role: "alert" }, `Could not make admin: ${(error as Error).message}`));
    }
  }

  // ---- sending
  let sending = false;
  async function send(): Promise<void> {
    const text = messageInput.value;
    if (!text.trim() || sending || !controller.canSend) return;
    sending = true;
    sendButton.disabled = true;
    try {
      await controller.sendText(text);
      messageInput.value = "";
    } catch (error) {
      ctx.announce(`Not sent: ${(error as Error).message}`);
    } finally {
      sending = false;
      update();
      messageInput.focus();
    }
  }

  // ---- rendering
  let nickVersion = 0;
  function nicknamesChanged(): void {
    nickVersion++;
    schedule();
  }
  const announced = new Set<string>();
  let firstRender = true;
  let scheduled = false;
  function schedule(): void {
    if (scheduled) return;
    scheduled = true;
    queueMicrotask(() => {
      scheduled = false;
      void names.ensure(collectIds()).then(update);
    });
  }

  function collectIds(): string[] {
    const ids = new Set<string>([stored.identity.id, ...controller.members.keys()]);
    if (controller.addedBy) ids.add(controller.addedBy);
    for (const item of controller.timeline) {
      if (item.type === "message") ids.add(item.sender);
      if (item.type === "membership") {
        ids.add(item.signer);
        if (item.subject) ids.add(item.subject);
      }
      if (item.type === "rejected" && item.claimedSender) ids.add(item.claimedSender);
    }
    return [...ids].filter((id) => id.length === 43);
  }

  function update(): void {
    phaseEl.textContent = PHASE_TEXT[controller.phase] ?? controller.phase;
    phaseEl.className = `phase phase-${controller.phase}`;
    renderStatus();
    renderTimeline();
    renderMembers();
    const canSend = controller.canSend && !sending;
    sendButton.disabled = !canSend;
    messageInput.disabled = controller.phase !== "ready";
    composer.hidden = controller.phase === "waiting" || controller.phase === "locked";
    composerNote.textContent =
      controller.phase !== "ready"
        ? "You can send once connected."
        : !controller.canSend
          ? "No verified room key for the current epoch yet; you cannot send."
          : "Enter sends, Shift+Enter adds a line. Encrypted in this browser before it is sent.";
    addSection.hidden = !(controller.phase === "ready" && controller.isAdmin);
  }

  let statusKey = "";
  function renderStatus(): void {
    // Re-render only when something shown changes, so selections and focus inside survive.
    const key = [controller.phase, controller.waitingReason, controller.nextAttemptAt, controller.error?.code, controller.justJoined, controller.addedBy, controller.rekeyPending, nickVersion].join("|");
    if (key === statusKey) return;
    statusKey = key;
    const parts: (HTMLElement | null)[] = [];
    switch (controller.phase) {
      case "waiting": {
        const retry = h("button", { type: "button", on: { click: () => void controller.retry() } }, "Check now");
        parts.push(
          h(
            "div",
            { class: "waiting" },
            h("h2", null, "You are not a member of this room yet"),
            controller.waitingReason === "no_room"
              ? h("p", { class: "warn" }, "The server says this room does not exist yet. Check the link with whoever sent it. This page keeps checking.")
              : null,
            h(
              "p",
              null,
              "Send your key below to an admin of this room and ask them to add you. Keep this page open: it checks every 15 seconds and lets you in as soon as you have been added. You can also come back to the link later.",
            ),
            ownKeyCard(ctx),
            h("p", { class: "row" }, retry, h("span", { class: "hint" }, controller.nextAttemptAt ? `Next check at ${formatTime(controller.nextAttemptAt)}.` : "")),
          ),
        );
        break;
      }
      case "locked":
        parts.push(h("p", { class: "warn" }, "This room is open in another tab of this app. Close it there, then reload this tab."));
        break;
      case "offline":
        parts.push(
          h(
            "p",
            { class: "warn" },
            `Cannot reach the server (${controller.error?.message ?? "network error"}). Retrying. `,
            h("button", { type: "button", on: { click: () => void controller.retry() } }, "Retry now"),
          ),
        );
        break;
      case "failed":
        parts.push(
          h(
            "div",
            { class: "error", role: "alert" },
            h("p", null, `Stopped: ${controller.error?.message ?? "unknown error"} (${controller.error?.code ?? "?"}).`),
            ["log_fork", "invalid_log", "log_incomplete"].includes(controller.error?.code ?? "")
              ? h(
                  "p",
                  null,
                  "The server sent a membership log that does not match or extend what this browser verified before. That is what a server trying to change who is in the room would look like. Do not trust this room until you have compared notes with the other members.",
                )
              : null,
            h("button", { type: "button", on: { click: () => void controller.retry() } }, "Try again"),
          ),
        );
        break;
      case "removed":
        parts.push(h("p", { class: "warn" }, "The verified membership log says you are no longer in this room. History you already have stays readable here."));
        break;
    }
    if (controller.justJoined && controller.phase === "ready") {
      parts.push(
        h(
          "p",
          { class: "ok" },
          "You have been added",
          controller.addedBy ? ` by ${names.label(controller.addedBy)}` : "",
          ". Check that this is someone you expected.",
        ),
      );
    }
    if (controller.phase === "ready" && controller.rekeyPending) {
      parts.push(h("p", { class: "hint" }, "Someone left; the room key will be rotated when the next message is sent."));
    }
    replace(statusPanel, ...parts);
  }

  function senderBlock(id: string): HTMLElement {
    const nick = names.nickname(id);
    return h(
      "span",
      { class: "sender" },
      h("strong", { dir: "auto" }, names.label(id)),
      nick && id !== stored.identity.id ? h("span", { class: "mono small" }, ` ${names.fingerprintOf(id)}`) : null,
    );
  }

  function renderItem(item: TimelineItem | NoKeyRun): HTMLElement {
    if (item.type === "no_key_run") {
      return h(
        "li",
        { class: "event" },
        `${item.count} message${item.count === 1 ? "" : "s"} from epoch${item.epochs.length === 1 ? "" : "s"} ${item.epochs.join(", ")} cannot be read: they were sent before you were added and no key for them was shared with you.`,
      );
    }
    switch (item.type) {
      case "message": {
        const body =
          !item.supported
            ? h("p", { class: "unsupported" }, `Unsupported message kind 0x${item.kind.toString(16).padStart(2, "0")} (${item.bodyLength} bytes). This app cannot display it.`)
            : item.kind === Kind.JSON
              ? h("div", null, h("span", { class: "tag" }, "JSON"), h("pre", { class: "body", dir: "auto" }, item.text ?? ""))
              : h("p", { class: "body", dir: "auto" }, item.text ?? "");
        return h(
          "li",
          { class: item.own ? "msg own" : "msg" },
          h("div", { class: "meta" }, senderBlock(item.sender), " ", h("time", { title: `sender's clock: ${new Date(item.sentAt).toISOString()}` }, formatTime(item.serverTime || item.sentAt))),
          item.parentMissing ? h("p", { class: "warn small" }, "Messages may be missing before this one: it follows a message this browser never received.") : null,
          body,
        );
      }
      case "rejected":
        return h(
          "li",
          { class: "rejected" },
          h("strong", null, "Rejected message. "),
          describeRejection(item.code),
          item.claimedSender ? h("span", null, " Claimed sender (unverified): ", names.label(item.claimedSender), ".") : null,
          h("span", { class: "mono small" }, ` [${item.code}${item.seq !== Number.MAX_SAFE_INTEGER ? `, #${item.seq}` : ""}]`),
        );
      case "membership":
        return h("li", { class: "event" }, describeMembership(item, (id) => names.label(id)), h("span", { class: "small" }, ` Epoch ${item.epoch}.`));
      case "key":
        return h(
          "li",
          { class: "rejected" },
          h("strong", null, "Key problem. "),
          `A room key for epoch ${item.epoch} was refused (${item.code}): messages of that epoch cannot be read.`,
        );
    }
  }

  function renderTimeline(): void {
    const nearBottom = timelineWrap.scrollHeight - timelineWrap.scrollTop - timelineWrap.clientHeight < 80;
    const arranged = arrange(controller.timeline);
    replace(timeline, ...arranged.map(renderItem));
    if (arranged.length === 0) {
      replace(timeline, h("li", { class: "event" }, controller.phase === "ready" ? "No messages yet." : "Nothing here yet."));
    }
    if (firstRender || nearBottom) timelineWrap.scrollTop = timelineWrap.scrollHeight;
    // Announce new live messages from others.
    for (const item of controller.timeline) {
      if (announced.has(item.key)) continue;
      announced.add(item.key);
      if (!firstRender && item.type === "message" && !item.own) ctx.announce(`New message from ${names.label(item.sender)}`);
    }
    firstRender = false;
  }

  let membersKey = "";
  function renderMembers(): void {
    const members = [...controller.members.entries()].sort((a, b) => b[1] - a[1] || names.label(a[0]).localeCompare(names.label(b[0])));
    const canPromote = controller.phase === "ready" && controller.isAdmin;
    const key = [controller.phase, canPromote, nickVersion, ...members.map(([id, role]) => `${id}:${role}:${names.fingerprintOf(id)}`)].join("|");
    if (key === membersKey) return;
    membersKey = key;
    if (members.length === 0) {
      replace(memberList, h("li", null, controller.phase === "ready" ? "No members." : "Not known until connected."));
      return;
    }
    replace(
      memberList,
      ...members.map(([id, role]) => {
        const editorSlot = h("div");
        const editButton = h(
          "button",
          {
            type: "button",
            class: "small-btn",
            on: {
              click: () => {
                if (editorSlot.firstChild) return replace(editorSlot);
                replace(editorSlot, nicknameEditor(ctx, id, () => (replace(editorSlot), nicknamesChanged())));
                editorSlot.querySelector("input")?.focus();
              },
            },
          },
          "Nickname",
        );
        const adminSlot = h("div");
        const promoteButton =
          canPromote && role !== Role.ADMIN && id !== stored.identity.id
            ? h(
                "button",
                {
                  type: "button",
                  class: "small-btn",
                  on: {
                    click: () => {
                      if (adminSlot.firstChild) return replace(adminSlot);
                      const yes = h("button", { type: "button", class: "primary", on: { click: () => void doMakeAdmin(id, adminSlot) } }, `Make ${names.label(id)} an admin`);
                      replace(
                        adminSlot,
                        h(
                          "div",
                          { class: "confirm-box", role: "group", aria: { label: "Confirm making this member an admin" } },
                          h("p", null, "Admins can add and remove people, and make others admins. You stay an admin too. All admins have the same powers, so they could also remove you."),
                          h("p", { class: "row" }, yes, h("button", { type: "button", on: { click: () => replace(adminSlot) } }, "Cancel")),
                        ),
                      );
                      yes.focus();
                    },
                  },
                },
                "Make admin",
              )
            : null;
        return h(
          "li",
          null,
          h("div", { class: "row" }, senderBlock(id), h("span", { class: "tag" }, roleName(role)), id === stored.identity.id ? null : editButton, promoteButton),
          identityDetails(ctx, id),
          editorSlot,
          adminSlot,
        );
      }),
    );
  }

  const unsubscribe = controller.onChange(() => {
    linkText.textContent = currentLink();
    schedule();
  });
  const onVisible = () => {
    if (document.visibilityState === "visible" && (controller.phase === "waiting" || controller.phase === "offline")) void controller.retry();
  };
  document.addEventListener("visibilitychange", onVisible);
  void ctx.app.updateRoom(record.room, { lastOpenedAt: Date.now() });
  void names.ensure([stored.identity.id]).then(() => {
    update();
    void controller.open();
  });

  return {
    element,
    dispose() {
      unsubscribe();
      document.removeEventListener("visibilitychange", onVisible);
      controller.close();
    },
  };
}
