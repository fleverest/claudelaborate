import { fingerprint, Kind, Role } from "chat-crypto";
import { MAX_LABEL, type RoomRecord } from "./appstore.js";
import type { AppContext } from "./context.js";
import { RoomController } from "./controller.js";
import { copyText, field, formatTime, h, replace } from "./dom.js";
import { agentInvite, roomLink } from "./links.js";
import { type BundleInfo, describeBundle } from "./names.js";
import { arrange, describeMembership, describeRejection, type MessageItem, type NoKeyRun, roleName, type TimelineItem } from "./timeline.js";
import { avatar, colourIndex, dayLabel, icon, initials, personInitials, roomDisplayName } from "./ui.js";
import { askToJoinPanel, joinRequestsSection } from "./joinrequests.js";
import { identityDetails, nicknameEditor } from "./widgets.js";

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

/** Consecutive messages from one sender within this time are grouped under one name. */
const GROUP_MS = 5 * 60_000;

type InfoTab = "members" | "add" | "link";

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
  const roomName = (): string => roomDisplayName(record);

  // ---- header
  const heading = h("h1", { tabindex: -1, dir: "auto" }, roomName());
  const avatarSlot = h("span", null, avatar(initials(record.label || "#"), record.room));
  const phaseEl = h("span", { class: "phase" });
  const membersSep = h("span", { aria: { hidden: "true" } }, " · ");
  const membersButton = h("button", { type: "button", class: "linklike", on: { click: () => openInfo("members") } });
  const header = h(
    "header",
    { class: "room-head" },
    h("a", { href: "#/", class: "button icon-btn back-btn", aria: { label: "Back to chats" } }, icon("back")),
    h("div", { class: "room-title" }, avatarSlot, h("div", { class: "room-title-text" }, heading, h("span", { class: "room-sub" }, phaseEl, membersSep, membersButton))),
    h("button", { type: "button", class: "icon-btn", title: "Room info", aria: { label: "Room info: members, adding people, room link" }, on: { click: () => openInfo() } }, icon("info")),
  );

  // ---- conversation
  const statusPanel = h("div", { class: "room-status" });
  const timeline = h("ol", { class: "timeline", aria: { label: "Conversation" } });
  const timelineWrap = h("section", { class: "timeline-wrap", aria: { label: "Messages" } }, statusPanel, timeline);

  // ---- composer
  const messageInput = h("textarea", { rows: 1, maxlength: 20_000, placeholder: "Write a message…", dir: "auto" });
  // The app's own two-bubble mark: clay when there is something to send, grey otherwise.
  const sendButton = h("button", { type: "submit", class: "send-btn", title: "Send (Enter)", aria: { label: "Send" } }, icon("send"));
  const composerNote = h("p", { class: "composer-note", id: "composer-note" });
  messageInput.setAttribute("aria-describedby", "composer-note");
  messageInput.id = "msg-input";
  const composer = h(
    "form",
    { class: "composer", on: { submit: (event) => (event.preventDefault(), void send()) } },
    h("div", { class: "composer-box" }, h("label", { for: "msg-input", class: "visually-hidden" }, "Message"), messageInput, sendButton),
  );
  const composerWrap = h("div", { class: "composer-wrap" }, composer, composerNote);
  const fitInput = (): void => {
    messageInput.style.height = "auto";
    messageInput.style.height = `${messageInput.scrollHeight + 2}px`;
  };
  messageInput.addEventListener("input", () => {
    fitInput();
    refreshSend();
  });
  messageInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      void send();
    }
  });

  // ---- room info pop-up: members, adding people, link and local name
  const memberList = h("ul", { class: "members" });
  const addSection = h("div", { class: "add-member" });
  const labelInput = h("input", { type: "text", maxlength: MAX_LABEL, value: record.label, autocomplete: "off" });
  const linkResult = h("span", { role: "status", class: "copy-result" });
  // ---- deleting this chat from this device, optionally leaving the room
  const deleteSlot = h("div");
  const leaveBox = h("input", { type: "checkbox", id: "delete-and-leave", checked: true });
  const leaveRow = h(
    "p",
    null,
    leaveBox,
    " ",
    h("label", { for: "delete-and-leave" }, "Also leave the room"),
    h("span", { class: "hint", id: "leave-hint" }, " You stop being a member: you can no longer read what is said there, and you would need to be added again to come back."),
  );
  const deleteButton = h("button", { type: "button", class: "danger" }, "Delete this chat…");
  deleteButton.addEventListener("click", () => {
    if (deleteSlot.firstChild) return replace(deleteSlot);
    const member = controller.phase === "ready";
    const leave = member && leaveBox.checked;
    const result = h("p", { role: "status" });
    const yes = h("button", { type: "button", class: "danger" }, leave ? "Leave and delete" : "Delete");
    yes.addEventListener("click", async () => {
      yes.disabled = true;
      result.textContent = leave ? "Leaving the room…" : "Deleting…";
      try {
        await controller.deleteChat({ leave });
        ctx.announce(leave ? "You left the room, and the chat was deleted from this device." : "Chat deleted from this device.");
        ctx.refreshSidebar();
        ctx.navigate("#/");
      } catch (error) {
        const code = (error as { code?: string }).code;
        result.textContent =
          code === "last_admin"
            ? "You are the only admin, so you cannot leave while others are in the room. Make someone else an admin first, or delete without leaving."
            : `Could not delete: ${(error as Error).message}`;
        yes.disabled = false;
      }
    });
    replace(
      deleteSlot,
      h(
        "div",
        { class: "confirm-box", role: "alertdialog", aria: { label: "Confirm deleting this chat" } },
        h(
          "p",
          null,
          leave
            ? "You will leave the room, and its messages and keys will be deleted from this browser. The other members keep their copies."
            : member
              ? "Its messages and keys will be deleted from this browser, but you stay a member. Opening the room's link again would bring it back, without the old messages."
              : "It will be removed from your chats on this device.",
        ),
        h("p", { class: "row" }, yes, h("button", { type: "button", on: { click: () => (replace(deleteSlot), deleteButton.focus()) } }, "Cancel")),
        result,
      ),
    );
    yes.focus();
  });
  const deleteSection = h(
    "section",
    { class: "dialog-section" },
    h("h3", null, "Delete this chat"),
    h("p", { class: "hint" }, "Deletes this chat and its history from this browser only."),
    leaveRow,
    h("p", null, deleteButton),
    deleteSlot,
  );

  const linkPanel = h(
    "div",
    null,
    h(
      "section",
      { class: "dialog-section" },
      h("h3", null, "Room link"),
      h("p", null, linkText),
      h(
        "p",
        { class: "row" },
        h(
          "button",
          {
            type: "button",
            class: "primary",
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
                // Includes this user's fingerprint, so their agent can recognise them in the room.
                const text = agentInvite(ctx.serverUrl, record.room, controller.genesis, await fingerprint(stored.identity.ed25519Pub));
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
        "The invite for an AI agent is the room link with a short note for the agent: what the link is, where its instructions are, your fingerprint so it can recognise you, and that it must brief the person it works for and get their consent, step by step, before downloading anything or joining, because the members of a room are anonymous to it. The agent still has to be added by an admin, like anyone else.",
      ),
      h("p", { class: "hint" }, "The link holds this server's address, the room ID and a check value for the room's first entry, never a key. The check value lets the person who opens it check that the server shows them this room and not another. Anyone with the link can ask to join; only an admin can add them."),
      record.joinedUnpinned
        ? h(
            "p",
            { class: "warn" },
            "You joined this room from a link without that fingerprint, so this app could not check that the server showed you the room your contact meant. Compare the member list with them over another channel.",
          )
        : null,
    ),
    h(
      "section",
      { class: "dialog-section" },
      h("h3", null, "Local name"),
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
                heading.textContent = roomName();
                replace(avatarSlot, avatar(initials(record.label || "#"), record.room));
                ctx.refreshSidebar();
                ctx.announce("Room name saved on this device.");
              }
            },
          },
        },
        field("Name for this room", labelInput, "Only stored in this browser. Rooms have no names in the protocol."),
        h("button", { type: "submit" }, "Save name"),
      ),
      h("p", { class: "small mono break" }, `Room ID ${record.room}`),
    ),
    deleteSection,
  );

  const tabs: Record<InfoTab, { button: HTMLButtonElement; panel: HTMLElement }> = {
    members: {
      button: h("button", { type: "button", role: "tab", id: "tab-members" }, "Members"),
      panel: h("div", null, h("p", { class: "hint" }, "Taken from the membership log as verified by this browser, not from the server's say-so."), memberList),
    },
    add: { button: h("button", { type: "button", role: "tab", id: "tab-add" }, "Add someone"), panel: addSection },
    link: { button: h("button", { type: "button", role: "tab", id: "tab-link" }, "Settings"), panel: linkPanel },
  };
  let currentTab: InfoTab = "members";
  function selectTab(tab: InfoTab): void {
    if (tabs[tab].button.hidden) tab = "members";
    currentTab = tab;
    for (const [name, { button, panel }] of Object.entries(tabs) as [InfoTab, (typeof tabs)[InfoTab]][]) {
      const selected = name === tab;
      button.setAttribute("aria-selected", String(selected));
      button.tabIndex = selected ? 0 : -1;
      panel.hidden = !selected;
    }
  }
  for (const [name, { button, panel }] of Object.entries(tabs) as [InfoTab, (typeof tabs)[InfoTab]][]) {
    panel.setAttribute("role", "tabpanel");
    panel.id = `panel-${name}`;
    panel.setAttribute("aria-labelledby", button.id);
    button.setAttribute("aria-controls", panel.id);
    button.addEventListener("click", () => selectTab(name));
  }
  const tabList = h("div", { class: "tabs", role: "tablist", aria: { label: "Room info" } }, tabs.members.button, tabs.add.button, tabs.link.button);
  // Arrow keys move between tabs, as in any tab list.
  tabList.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    const order = (Object.keys(tabs) as InfoTab[]).filter((name) => !tabs[name].button.hidden);
    const next = order[(order.indexOf(currentTab) + (event.key === "ArrowRight" ? 1 : order.length - 1)) % order.length];
    selectTab(next);
    tabs[next].button.focus();
  });
  const infoDialog = h(
    "dialog",
    { class: "dialog", aria: { labelledby: "room-info-title" } },
    h(
      "div",
      { class: "dialog-head" },
      h("h2", { id: "room-info-title" }, "Room info"),
      h("button", { type: "button", class: "icon-btn", aria: { label: "Close" }, on: { click: () => infoDialog.close() } }, icon("close")),
    ),
    tabList,
    h("div", { class: "dialog-body" }, tabs.members.panel, tabs.add.panel, tabs.link.panel),
  );
  // A click on the backdrop lands on the dialog element itself.
  infoDialog.addEventListener("click", (event) => {
    if (event.target === infoDialog) infoDialog.close();
  });
  function openInfo(tab: InfoTab = currentTab): void {
    selectTab(tab);
    if (!infoDialog.open) infoDialog.showModal();
    tabs[currentTab].button.focus();
  }
  selectTab("members");

  const element = h("div", { class: "room" }, header, timelineWrap, composerWrap, infoDialog);

  // ---- add member flow
  let pending: BundleInfo | null = null;
  const bundleInput = h("textarea", { rows: 4, spellcheck: false, class: "mono", autocomplete: "off" });
  const checkResult = h("div", { class: "check-result", aria: { live: "polite" } });
  const roleSelect = h("select", null, h("option", { value: String(Role.MEMBER) }, "Member"), h("option", { value: String(Role.ADMIN) }, "Admin (can add and remove people)"));
  const checkForm = h(
    "form",
    { on: { submit: (event) => (event.preventDefault(), void checkBundle()) } },
    h("h3", null, "Add someone"),
    field("Their key (paste what they sent you)", bundleInput, "The 184-character key their app shows under “My key”."),
    h("button", { type: "submit", class: "primary" }, "Check key"),
  );
  // Pending requests to join come first: for most people that is how they arrive.
  const requestsSlot = h("div");
  replace(addSection, requestsSlot, h("section", { class: "dialog-section" }, checkForm, checkResult));
  const requestKey = (): string => (controller.isAdmin ? controller.joinRequests.map((r) => r.id).join(",") : "");
  let shownRequests = "";
  function renderRequests(): void {
    const key = requestKey();
    const count = controller.isAdmin ? controller.joinRequests.length : 0;
    tabs.add.button.textContent = count > 0 ? `Add someone (${count})` : "Add someone";
    if (key === shownRequests) return;
    shownRequests = key;
    replace(requestsSlot, controller.isAdmin ? joinRequestsSection(ctx, controller, (message) => ctx.announce(message)) : null);
  }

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
  function refreshSend(): void {
    sendButton.disabled = !(controller.canSend && !sending && messageInput.value.trim() !== "");
  }
  async function send(): Promise<void> {
    const text = messageInput.value;
    if (!text.trim() || sending || !controller.canSend) return;
    sending = true;
    sendButton.disabled = true;
    try {
      await controller.sendText(text);
      messageInput.value = "";
      fitInput();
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

  let lastPhase = "";
  function update(): void {
    phaseEl.textContent = PHASE_TEXT[controller.phase] ?? controller.phase;
    phaseEl.className = `phase phase-${controller.phase}`;
    const count = controller.members.size;
    membersButton.textContent = `${count} member${count === 1 ? "" : "s"}`;
    membersButton.hidden = membersSep.hidden = count === 0;
    renderStatus();
    renderTimeline();
    renderMembers();
    renderRequests();
    refreshSend();
    messageInput.disabled = controller.phase !== "ready";
    composerWrap.hidden = controller.phase === "waiting" || controller.phase === "locked";
    const problem =
      controller.phase !== "ready" ? "You can send once connected." : !controller.canSend ? "No verified room key for the current epoch yet; you cannot send." : null;
    composerNote.textContent = problem ?? "Enter sends, Shift+Enter adds a line. Encrypted in this browser before it is sent.";
    composerNote.classList.toggle("visually-hidden", problem === null);
    tabs.add.button.hidden = !(controller.phase === "ready" && controller.isAdmin);
    leaveRow.hidden = controller.phase !== "ready";
    if (tabs.add.button.hidden && currentTab === "add") selectTab("members");
    if (controller.phase !== lastPhase) {
      lastPhase = controller.phase;
      // The room's status in the chat list (created, joined, removed) may have changed.
      ctx.refreshSidebar();
    }
  }

  let statusKey = "";
  function renderStatus(): void {
    // Re-render only when something shown changes, so selections and focus inside survive.
    const key = [controller.phase, controller.waitingReason, controller.nextAttemptAt, controller.requested?.at, requestKey(), controller.error?.code, controller.justJoined, controller.addedBy, controller.rekeyPending, nickVersion].join("|");
    if (key === statusKey) return;
    statusKey = key;
    const parts: (HTMLElement | null)[] = [];
    const waitingToJoin = controller.phase === "ready" && controller.isAdmin ? controller.joinRequests.length : 0;
    if (waitingToJoin > 0) {
      parts.push(
        h(
          "p",
          { class: "notice" },
          `${waitingToJoin} ${waitingToJoin === 1 ? "person has" : "people have"} asked to join. `,
          h("button", { type: "button", class: "small-btn", on: { click: () => openInfo("add") } }, "Review"),
        ),
      );
    }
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
            controller.waitingReason === "no_room" ? null : askToJoinPanel(ctx, controller),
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
        if (controller.error?.code === "create_closed") {
          parts.push(
            h(
              "div",
              { class: "warn", role: "alert" },
              h("p", null, "Creating new rooms is turned off on this server for now. You can still join a room that someone invites you to."),
              h(
                "button",
                {
                  type: "button",
                  on: {
                    click: async () => {
                      await controller.deleteChat({ leave: false });
                      ctx.refreshSidebar();
                      ctx.navigate("#/");
                    },
                  },
                },
                "Remove this chat",
              ),
            ),
          );
          break;
        }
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
          { class: "ok notice" },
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

  const personAvatar = (id: string): HTMLElement => avatar(personInitials(names.nickname(id), names.fingerprintOf(id)), id, "sm");
  const messageTime = (item: MessageItem): number => item.serverTime || item.sentAt;
  const clock = (ms: number): string => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

  function renderMessage(item: MessageItem, continued: boolean): HTMLElement {
    const name = item.own ? "You" : names.label(item.sender);
    const nick = names.nickname(item.sender);
    const body = !item.supported
      ? h("p", { class: "unsupported" }, `Unsupported message kind 0x${item.kind.toString(16).padStart(2, "0")} (${item.bodyLength} bytes). This app cannot display it.`)
      : item.kind === Kind.JSON
        ? h("div", null, h("span", { class: "tag" }, "JSON"), h("pre", { class: "body", dir: "auto" }, item.text ?? ""))
        : h("p", { class: "body", dir: "auto" }, item.text ?? "");
    const showName = !item.own && !continued;
    const bubble = h(
      "div",
      { class: "bubble" },
      showName
        ? h(
            "span",
            { class: `sender c-${colourIndex(item.sender)}` },
            h("span", { dir: "auto" }, name),
            nick ? h("span", { class: "mono" }, ` ${names.fingerprintOf(item.sender)}`) : null,
          )
        : h("span", { class: "visually-hidden" }, `${name}: `),
      item.parentMissing ? h("p", { class: "warn" }, "Messages may be missing before this one: it follows a message this browser never received.") : null,
      body,
      h("span", { class: "time", title: `sender's clock: ${new Date(item.sentAt).toISOString()}` }, clock(messageTime(item))),
    );
    return h(
      "li",
      { class: `msg${item.own ? " own" : ""}${continued ? " cont" : ""}` },
      item.own ? null : h("span", { class: "av-slot" }, continued ? null : personAvatar(item.sender)),
      bubble,
    );
  }

  function renderItem(item: TimelineItem | NoKeyRun, continued: boolean): HTMLElement {
    if (item.type === "no_key_run") {
      return h(
        "li",
        { class: "event" },
        h(
          "span",
          { class: "pill" },
          `${item.count} message${item.count === 1 ? "" : "s"} from epoch${item.epochs.length === 1 ? "" : "s"} ${item.epochs.join(", ")} cannot be read: they were sent before you were added and no key for them was shared with you.`,
        ),
      );
    }
    switch (item.type) {
      case "message":
        return renderMessage(item, continued);
      case "rejected":
        return h(
          "li",
          { class: "rejected" },
          h(
            "div",
            { class: "bubble" },
            h("strong", null, "Rejected message. "),
            describeRejection(item.code),
            item.claimedSender ? h("span", null, " Claimed sender (unverified): ", names.label(item.claimedSender), ".") : null,
            h("span", { class: "mono small" }, ` [${item.code}${item.seq !== Number.MAX_SAFE_INTEGER ? `, #${item.seq}` : ""}]`),
          ),
        );
      case "membership":
        return h("li", { class: "event" }, h("span", { class: "pill" }, describeMembership(item, (id) => names.label(id)), ` Epoch ${item.epoch}.`));
      case "key":
        return h(
          "li",
          { class: "rejected" },
          h("div", { class: "bubble" }, h("strong", null, "Key problem. "), `A room key for epoch ${item.epoch} was refused (${item.code}): messages of that epoch cannot be read.`),
        );
    }
  }

  function renderTimeline(): void {
    const nearBottom = timelineWrap.scrollHeight - timelineWrap.scrollTop - timelineWrap.clientHeight < 80;
    const arranged = arrange(controller.timeline);
    const nodes: HTMLElement[] = [];
    let day = "";
    let previous: MessageItem | null = null;
    for (const item of arranged) {
      if (item.type !== "message") {
        // Only messages carry a send time; log entries are dated when this device saw them, so they start no new day.
        nodes.push(renderItem(item, false));
        previous = null;
        continue;
      }
      const at = messageTime(item);
      const itemDay = new Date(at).toDateString();
      if (itemDay !== day) {
        day = itemDay;
        nodes.push(h("li", { class: "day" }, h("span", { class: "pill" }, dayLabel(at))));
        previous = null;
      }
      const continued = previous !== null && previous.sender === item.sender && at - messageTime(previous) < GROUP_MS;
      nodes.push(renderMessage(item, continued));
      previous = item;
    }
    replace(timeline, ...nodes);
    if (arranged.length === 0) {
      replace(timeline, h("li", { class: "event" }, h("span", { class: "pill" }, controller.phase === "ready" ? "No messages yet. Say hello!" : "Nothing here yet.")));
    }
    if (firstRender || nearBottom) timelineWrap.scrollTop = timelineWrap.scrollHeight;
    // Announce new live messages from others.
    for (const item of controller.timeline) {
      if (announced.has(item.key)) continue;
      announced.add(item.key);
      if (!firstRender && item.type === "message" && !item.own) ctx.announce(`New message from ${names.label(item.sender)}`);
    }
    firstRender = false;
    // The newest message or membership change, for this room's line in the chat list.
    for (let i = arranged.length - 1; i >= 0; i--) {
      const item = arranged[i];
      if (item.type === "message" || item.type === "membership") {
        ctx.noteActivity(record.room, item);
        break;
      }
    }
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
        const isMe = id === stored.identity.id;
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
          canPromote && role !== Role.ADMIN && !isMe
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
        // Admins can remove members who are not admins (an admin leaves on their own).
        const removeSlot = h("div");
        const removeButton =
          canPromote && role !== Role.ADMIN && !isMe
            ? h(
                "button",
                {
                  type: "button",
                  class: "small-btn",
                  on: {
                    click: () => {
                      if (removeSlot.firstChild) return replace(removeSlot);
                      const name = names.nickname(id) ?? names.fingerprintOf(id);
                      const result = h("p", { role: "status" });
                      const yes = h("button", { type: "button", class: "danger" }, `Remove ${name}`);
                      yes.addEventListener("click", async () => {
                        yes.disabled = true;
                        result.textContent = "Removing and changing the room key…";
                        try {
                          await controller.removeMember(id);
                          replace(removeSlot);
                          ctx.announce(`Removed ${name}.`);
                        } catch (error) {
                          result.textContent = `Could not remove them: ${(error as Error).message}`;
                          yes.disabled = false;
                        }
                      });
                      replace(
                        removeSlot,
                        h(
                          "div",
                          { class: "confirm-box", role: "group", aria: { label: "Confirm removing this member" } },
                          h(
                            "p",
                            null,
                            "They will be taken out of the room and the room's key changed, so they cannot read anything said from now on. They keep whatever they have already seen. You can add them again later.",
                          ),
                          h("p", { class: "row" }, yes, h("button", { type: "button", on: { click: () => replace(removeSlot) } }, "Cancel")),
                          result,
                        ),
                      );
                      yes.focus();
                    },
                  },
                },
                "Remove",
              )
            : null;
        return h(
          "li",
          null,
          h(
            "div",
            { class: "member-row" },
            personAvatar(id),
            h(
              "span",
              { class: "member-name" },
              h("strong", { dir: "auto" }, isMe ? "You" : (names.nickname(id) ?? names.label(id))),
              isMe || names.nickname(id) ? h("span", { class: "mono" }, names.fingerprintOf(id)) : h("span", { class: "small" }, "No nickname yet"),
            ),
            h("span", { class: `tag${role === Role.ADMIN ? "" : " member"}` }, roleName(role)),
            isMe ? null : editButton,
            promoteButton,
            removeButton,
          ),
          identityDetails(ctx, id),
          editorSlot,
          adminSlot,
          removeSlot,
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
      if (infoDialog.open) infoDialog.close();
      controller.close();
    },
  };
}
