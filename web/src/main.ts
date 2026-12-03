/**
 * App shell: routing, the two-pane layout (chat list on the left, the open
 * chat or page on the right), onboarding (a step-by-step wizard to create or
 * import an identity), and settings (key, backup, nicknames, storage, limits).
 */
import "./styles.css";
import { newRoomId } from "chat-client";
import { AppStore, MAX_LABEL, type RoomRecord, type StoredIdentity } from "./appstore.js";
import type { AppContext } from "./context.js";
import { openDatabase } from "./db.js";
import { copyText, download, field, h, replace } from "./dom.js";
import { backupText, changePassphrase, checkNewPassphrase, checkPassphrase, createIdentity, importBackup, MIN_PASSPHRASE, parseBackupInput } from "./identity.js";
import { parseHash, parseJoinInput, roomHash } from "./links.js";
import { describeBundle, Names } from "./names.js";
import { type RoomView, roomView } from "./roomview.js";
import { arrange, describeMembership, type MembershipItem, type MessageItem, type TimelineItem } from "./timeline.js";
import { avatar, icon, initials, personInitials, roomDisplayName, shortTime } from "./ui.js";
import { identityDetails, nicknameEditor, ownKeyCard } from "./widgets.js";

const appEl = document.getElementById("app") as HTMLElement;
const sidebar = document.getElementById("sidebar") as HTMLElement;
const main = document.getElementById("main") as HTMLElement;
const statusLine = document.getElementById("status") as HTMLElement;
// Which build this is: the commit hash, set at build time.
const BUILD = typeof __BUILD_VERSION__ === "string" ? __BUILD_VERSION__ : "";

const TRUST_TEXT =
  "Messages are encrypted in this browser. But this page's code is served by the same server that relays them, so you are trusting that server not to change it.";

type Kid = Node | string | null | undefined | false;

let current: RoomView | null = null;
/** The room open in the right pane, highlighted in the chat list. */
let activeRoom: string | null = null;
/** Newest item seen live in a room this session (the store may not keep history). */
const activity = new Map<string, TimelineItem>();
let statusTimer: ReturnType<typeof setTimeout> | undefined;
let sidebarTimer: ReturnType<typeof setTimeout> | undefined;

function supported(): string | null {
  if (!window.isSecureContext || !crypto?.subtle) return "This page needs a secure context (HTTPS) for WebCrypto.";
  if (!("indexedDB" in window)) return "This browser has no IndexedDB, so it cannot keep your identity.";
  return null;
}

/** Ed25519 and X25519 in WebCrypto are required (SPEC §1). */
async function hasCurves(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    await crypto.subtle.generateKey("X25519", false, ["deriveBits"]);
    return true;
  } catch {
    return false;
  }
}

async function requestPersistence(): Promise<boolean | null> {
  try {
    if (!navigator.storage?.persist) return null;
    if (await navigator.storage.persisted()) return true;
    return await navigator.storage.persist();
  } catch {
    return null;
  }
}

async function start(): Promise<void> {
  const problem = supported() ?? ((await hasCurves()) ? null : "This browser's WebCrypto lacks Ed25519 or X25519. Use a current Chrome, Firefox or Safari.");
  if (problem) {
    replace(main, h("h1", null, "Cannot run here"), h("p", { class: "error" }, problem));
    return;
  }
  const db = await openDatabase();
  const app = new AppStore(db);
  const stored = await app.getIdentity();
  const ctx: AppContext = {
    app,
    stored,
    names: new Names(await app.getNicknames(), stored?.identity.id ?? null),
    serverUrl: location.origin,
    rerender: () => void render(ctx),
    navigate: (hash) => {
      if (location.hash === hash) void render(ctx);
      else location.hash = hash;
    },
    announce: (text) => {
      statusLine.textContent = "";
      // A fresh text node makes screen readers announce repeats too.
      setTimeout(() => (statusLine.textContent = text), 30);
      clearTimeout(statusTimer);
      statusTimer = setTimeout(() => (statusLine.textContent = ""), 8_000);
    },
    setNickname: async (id, name) => {
      await app.setNickname(id, name);
      ctx.names.nicknames = await app.getNicknames();
      ctx.refreshSidebar();
    },
    refreshSidebar: () => {
      clearTimeout(sidebarTimer);
      sidebarTimer = setTimeout(() => void renderSidebar(ctx), 200);
    },
    noteActivity: (room, item) => {
      const previous = activity.get(room);
      if (previous?.key === item.key) return;
      if (!previous || itemTime(item) >= itemTime(previous)) {
        activity.set(room, item);
        ctx.refreshSidebar();
      }
    },
  };
  if (stored) void requestPersistence();
  window.addEventListener("hashchange", () => void render(ctx));
  // The skip link moves focus without touching the hash, which is the router.
  document.querySelector("a.skip")?.addEventListener("click", (event) => {
    event.preventDefault();
    main.focus();
  });
  await render(ctx);
}

function focusHeading(): void {
  const heading = main.querySelector("h1");
  if (heading) {
    heading.setAttribute("tabindex", "-1");
    heading.focus({ preventScroll: false });
  }
}

let renderSeq = 0;
async function render(ctx: AppContext): Promise<void> {
  const seq = ++renderSeq;
  current?.dispose();
  current = null;
  const route = parseHash(location.hash);
  if (ctx.stored) await ctx.names.ensure([ctx.stored.identity.id]);
  if (seq !== renderSeq) return;

  if (!ctx.stored) {
    setLayout("onboarding");
    activeRoom = null;
    replace(main, onboarding(ctx, route.view === "room" ? route.room : null));
    if (seq === renderSeq) focusHeading();
    return;
  }
  setLayout("app", route.view === "home" ? "list" : "detail");
  activeRoom = route.view === "room" ? route.room : null;
  void renderSidebar(ctx);

  if (route.view === "room") {
    let record = await ctx.app.getRoom(route.room);
    if (!record) {
      // Opened from a link: remember the room and wait to be added.
      if (!route.genesis) {
        // A bare room ID gives nothing to check the room against: the server could show any room it liked.
        replace(
          main,
          page(
            "This link is incomplete",
            h(
              "p",
              { class: "warn", role: "alert" },
              "This link has a room ID but not the room's check value (the part after the dot), so this app cannot check that the server shows you the room your contact meant. It was not opened.",
            ),
            h("p", null, "Ask whoever sent it for the full link. In their room it is under “Room info”, then “Link & name”, and looks like …/#/r/<room>.<fingerprint>."),
            h("p", null, h("a", { href: "#/" }, "Go to your chats")),
          ),
        );
        if (seq === renderSeq) focusHeading();
        return;
      }
      record = { room: route.room, label: "", addedAt: Date.now(), status: "pending", lastOpenedAt: Date.now(), genesis: route.genesis };
      await ctx.app.putRoom(record);
      ctx.refreshSidebar();
    } else if (route.genesis && !record.genesis && record.status === "pending") {
      record = (await ctx.app.updateRoom(route.room, { genesis: route.genesis })) ?? record;
    }
    if (seq !== renderSeq) return;
    if (route.genesis && record.genesis && route.genesis !== record.genesis) {
      // Same room ID, different first entry: not the room this device knows.
      replace(
        main,
        page(
          "This link does not match your room",
          h(
            "p",
            { class: "warn", role: "alert" },
            "This link uses the ID of a room you already have, but names a different starting point for it. It was not opened. Ask whoever sent it where it came from.",
          ),
          h("p", null, h("a", { href: roomHash(record.room, record.genesis ?? null) }, "Open the room you already have")),
        ),
      );
      if (seq === renderSeq) focusHeading();
      return;
    }
    current = roomView(ctx, record);
    replace(main, current.element);
  } else if (route.view === "settings") {
    replace(main, await settings(ctx));
  } else if (route.view === "about") {
    replace(
      main,
      page(
        "About this app",
        limitsSection(),
        h(
          "p",
          null,
          "Bringing an AI agent into a room? Point it at ",
          h("span", { class: "mono" }, `${location.origin}/agent`),
          ". That page tells an agent how to join and what to ask you for.",
        ),
      ),
    );
  } else if (route.view === "invalid") {
    replace(main, page("Not found", h("p", null, route.reason), h("p", null, h("a", { href: "#/" }, "Go to your chats"))));
  } else {
    replace(main, home(ctx));
  }
  if (seq === renderSeq) focusHeading();
}

/** Onboarding fills the window; the app shows the chat list and a pane ("list"/"detail" matter on narrow screens). */
function setLayout(mode: "onboarding" | "app", view: "list" | "detail" = "list"): void {
  appEl.dataset.mode = mode;
  appEl.dataset.view = view;
  sidebar.hidden = mode !== "app";
}

/** A page in the right pane: a header (with a way back on narrow screens) and scrolling content. */
function page(title: string, ...children: Kid[]): HTMLElement {
  return h(
    "div",
    { class: "page" },
    h(
      "header",
      { class: "page-head" },
      h("a", { href: "#/", class: "button icon-btn back-btn", aria: { label: "Back to chats" } }, icon("back")),
      h("h1", { tabindex: -1 }, title),
    ),
    h("div", { class: "page-body" }, ...children),
  );
}

// ------------------------------------------------------------ chat list

const itemTime = (item: TimelineItem): number => (item.type === "message" ? item.serverTime || item.sentAt : item.recordedAt);

/** The newest message or membership change in a room, in the order the room shows them. */
async function lastItem(ctx: AppContext, room: string): Promise<MessageItem | MembershipItem | null> {
  const arranged = arrange(await ctx.app.getTimeline(room));
  for (let i = arranged.length - 1; i >= 0; i--) {
    const item = arranged[i];
    if (item.type === "message" || item.type === "membership") return item;
  }
  return null;
}

function previewOf(ctx: AppContext, record: RoomRecord, last: TimelineItem | null): Kid[] {
  if (record.status === "pending") return ["Waiting to be added"];
  if (record.status === "creating") return ["Being created…"];
  if (record.status === "removed") return ["You are no longer a member"];
  if (!last) return ["No messages yet"];
  if (last.type === "message") {
    const who = last.own ? "You" : ctx.names.label(last.sender);
    return [h("span", { class: "who" }, `${who}: `), last.supported ? (last.text ?? "") : "Unsupported message"];
  }
  if (last.type === "membership") return [describeMembership(last, (id) => ctx.names.label(id))];
  return [""];
}

let sidebarSeq = 0;
async function renderSidebar(ctx: AppContext): Promise<void> {
  const stored = ctx.stored;
  if (!stored) return;
  const seq = ++sidebarSeq;
  const rooms = await ctx.app.getRooms();
  const entries = await Promise.all(
    rooms.map(async (record) => {
      const fromStore = await lastItem(ctx, record.room);
      const live = activity.get(record.room) ?? null;
      const last = live && (!fromStore || itemTime(live) >= itemTime(fromStore)) ? live : fromStore;
      return { record, last, time: last ? itemTime(last) : record.lastOpenedAt };
    }),
  );
  const ids = entries.flatMap(({ last }) => (last?.type === "message" ? [last.sender] : last?.type === "membership" ? [last.signer, last.subject ?? ""] : []));
  await ctx.names.ensure([stored.identity.id, ...ids.filter((id) => id.length === 43)]);
  if (seq !== sidebarSeq) return;
  entries.sort((a, b) => b.time - a.time);

  const list =
    entries.length === 0
      ? h("p", { class: "chat-empty" }, "No chats yet. Press + to create a room, or open a room link someone sent you.")
      : h(
          "ul",
          null,
          ...entries.map(({ record, last, time }) => {
            const name = roomDisplayName(record);
            return h(
              "li",
              null,
              h(
                "a",
                {
                  href: roomHash(record.room, record.genesis ?? null),
                  class: "chat-row",
                  aria: record.room === activeRoom ? { current: "page" } : undefined,
                },
                avatar(initials(record.label || "#"), record.room),
                h(
                  "span",
                  { class: "chat-main" },
                  h("span", { class: "chat-top" }, h("span", { class: "chat-name", dir: "auto" }, name), h("span", { class: "chat-time" }, shortTime(time))),
                  h("span", { class: "chat-preview", dir: "auto" }, ...previewOf(ctx, record, last)),
                ),
              ),
            );
          }),
        );

  replace(
    sidebar,
    h(
      "div",
      { class: "side-head" },
      h("a", { href: "#/", class: "brand" }, h("span", { class: "logo", aria: { hidden: "true" } }), h("span", { class: "brand-name" }, "claudelaborate")),
      h("button", { type: "button", class: "icon-btn new-chat", title: "New chat", aria: { label: "New chat" }, on: { click: () => openNewChat(ctx) } }, icon("plus")),
    ),
    h("p", { class: "side-label", aria: { hidden: "true" } }, "Chats"),
    h("nav", { class: "chat-list", aria: { label: "Chats" } }, list),
    h(
      "div",
      { class: "side-foot" },
      h(
        "div",
        { class: "me-row" },
        avatar(personInitials(undefined, ctx.names.fingerprintOf(stored.identity.id)), stored.identity.id, "sm"),
        h("span", { class: "me-text" }, h("strong", null, "You"), h("span", { class: "mono fp" }, ctx.names.fingerprintOf(stored.identity.id))),
        h("a", { href: "#/settings", class: "button icon-btn", title: "Key, backup & settings", aria: { label: "Key, backup & settings" } }, icon("settings")),
      ),
      stored.backup ? null : h("a", { href: "#/settings", class: "side-warn" }, "⚠ This identity has no backup"),
      h("p", { class: "side-trust" }, icon("lock"), h("span", null, TRUST_TEXT, " ", h("a", { href: "#/about" }, "What this cannot protect"))),
      BUILD ? h("span", { class: "version", title: "Which release of this app you are looking at. The agent tool prints the same label for the same release." }, `build ${BUILD}`) : null,
    ),
  );
  sidebar.hidden = appEl.dataset.mode !== "app";
}

/** The "New chat" pop-up: create a room, or open a link someone sent. */
function openNewChat(ctx: AppContext): void {
  const label = h("input", { type: "text", maxlength: MAX_LABEL, autocomplete: "off", placeholder: "e.g. Project team" });
  const joinInput = h("input", { type: "text", autocomplete: "off", spellcheck: false, placeholder: "Paste the room link" });
  const joinMsg = h("div", { aria: { live: "polite" } });
  const dialog = h("dialog", { class: "dialog", aria: { labelledby: "new-chat-title" } });
  const createButton = h("button", { type: "submit", class: "primary" }, "Create room");
  const createForm = h(
    "form",
    {
      on: {
        submit: async (event) => {
          event.preventDefault();
          if (createButton.disabled) return;
          createButton.disabled = true;
          const room = newRoomId();
          await ctx.app.putRoom({ room, label: label.value, addedAt: Date.now(), status: "creating", lastOpenedAt: Date.now() });
          dialog.close();
          ctx.navigate(roomHash(room));
        },
      },
    },
    h("h3", null, "Create a room"),
    h("p", { class: "hint" }, "You become its first admin. Then add people from the room's info."),
    field("Name (optional, only on this device)", label),
    createButton,
  );
  const joinForm = h(
    "form",
    {
      on: {
        submit: (event) => {
          event.preventDefault();
          const parsed = parseJoinInput(joinInput.value, ctx.serverUrl);
          if ("error" in parsed) {
            replace(joinMsg, h("p", { class: "error", role: "alert" }, parsed.error));
            return;
          }
          dialog.close();
          ctx.navigate(roomHash(parsed.room, parsed.genesis));
        },
      },
    },
    h("h3", null, "Open a room link"),
    field("Room link", joinInput, "Paste a link someone sent you. Opening it in the browser works too."),
    h("button", { type: "submit" }, "Open"),
    joinMsg,
  );
  replace(
    dialog,
    h(
      "div",
      { class: "dialog-head" },
      h("h2", { id: "new-chat-title" }, "New chat"),
      h("button", { type: "button", class: "icon-btn", aria: { label: "Close" }, on: { click: () => dialog.close() } }, icon("close")),
    ),
    h("div", { class: "dialog-body" }, h("section", { class: "dialog-section" }, createForm), h("section", { class: "dialog-section" }, joinForm)),
  );
  dialog.addEventListener("close", () => dialog.remove());
  // A click on the backdrop lands on the dialog element itself.
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  document.body.append(dialog);
  dialog.showModal();
  label.focus();
}

// ------------------------------------------------------------- onboarding

/**
 * Setting up this browser, one step per screen: 1) new or returning,
 * 2) protect the new identity with a backup passphrase (or import a backup),
 * 3) ready, with the backup to save.
 */
function onboarding(ctx: AppContext, pendingRoom: string | null): HTMLElement {
  const steps = h("ol", { class: "steps", aria: { label: "Setup progress" } });
  const card = h("section", { class: "wizard-card" });

  function show(step: number, second: string, ...children: Kid[]): void {
    const labels = ["Get started", second, "Ready"];
    replace(
      steps,
      ...labels.map((label, i) =>
        h(
          "li",
          { class: i + 1 < step ? "done" : i + 1 === step ? "current" : "", aria: i + 1 === step ? { current: "step" } : undefined },
          h("span", { class: "dot", aria: { hidden: "true" } }, i + 1 < step ? "✓" : String(i + 1)),
          h("span", null, label),
        ),
      ),
    );
    replace(card, ...children);
    (card.querySelector("h1") as HTMLElement | null)?.focus();
  }

  const welcome = (): void =>
    show(
      1,
      "Protect it",
      h("h1", { tabindex: -1 }, "Set up this browser"),
      h("p", { class: "lead" }, "Your identity is a key pair made and kept in this browser. There is no account, email or phone number."),
      pendingRoom
        ? h("p", { class: "notice" }, "You opened a link to a room. First create or import your identity; then you will see what to send to the room's admin.")
        : null,
      h(
        "div",
        { class: "choices" },
        h("button", { type: "button", class: "choice", on: { click: () => protect() } }, h("strong", null, "I'm new"), h("span", null, "Create a new identity in this browser.")),
        h("button", { type: "button", class: "choice", on: { click: () => restore() } }, h("strong", null, "I have a backup"), h("span", null, "Use an identity you saved from this app.")),
      ),
    );

  function protect(): void {
    const pass = h("input", { type: "password", autocomplete: "new-password", minlength: MIN_PASSPHRASE });
    const pass2 = h("input", { type: "password", autocomplete: "new-password" });
    const noBackup = h("input", { type: "checkbox", id: "no-backup" });
    const createMsg = h("div", { aria: { live: "polite" } });
    const createBtn = h("button", { type: "submit", class: "primary" }, "Create my identity");
    noBackup.addEventListener("change", () => {
      pass.disabled = pass2.disabled = noBackup.checked;
    });
    const form = h(
      "form",
      {
        on: {
          submit: async (event) => {
            event.preventDefault();
            let passphrase: string | null = null;
            if (!noBackup.checked) {
              const problem = checkNewPassphrase(pass.value, pass2.value);
              if (problem) {
                replace(createMsg, h("p", { class: "error", role: "alert" }, problem));
                pass.focus();
                return;
              }
              passphrase = pass.value;
            }
            createBtn.disabled = true;
            replace(createMsg, h("p", null, passphrase ? "Creating your identity and encrypting its backup (a few seconds)…" : "Creating your identity…"));
            try {
              const stored = await createIdentity(passphrase);
              passphrase = null;
              pass.value = pass2.value = "";
              await adopt(ctx, stored);
              ctx.announce("Identity created.");
              await ready(stored, false);
            } catch (error) {
              replace(createMsg, h("p", { class: "error", role: "alert" }, `Failed: ${(error as Error).message}`));
              createBtn.disabled = false;
            }
          },
        },
      },
      h(
        "p",
        null,
        "Your identity is a key pair made in this browser. The private keys are stored so that not even this page's own code can read them out again. That means a backup can only be made now, while they are being created.",
      ),
      field("Backup passphrase", pass, `At least ${MIN_PASSPHRASE} characters. It encrypts the backup; nobody can recover it for you.`),
      field("Repeat passphrase", pass2),
      h(
        "div",
        { class: "field check" },
        noBackup,
        h("label", { for: "no-backup" }, "No backup. I understand this identity can then never be exported or moved, and is lost if this browser's data is cleared."),
      ),
      createMsg,
      h("div", { class: "wizard-actions" }, h("button", { type: "button", on: { click: welcome } }, "Back"), createBtn),
    );
    show(2, "Protect it", h("h1", { tabindex: -1 }, "Protect your identity"), form);
  }

  function restore(): void {
    show(
      2,
      "Import",
      h("h1", { tabindex: -1 }, "Import your backup"),
      importIdentityForm(ctx, false, (stored) => void ready(stored, true)),
      h("div", { class: "wizard-actions" }, h("button", { type: "button", on: { click: welcome } }, "Back"), h("span")),
    );
  }

  async function ready(stored: StoredIdentity, imported: boolean): Promise<void> {
    await ctx.names.ensure([stored.identity.id]);
    const go = (): void => (pendingRoom ? ctx.rerender() : ctx.navigate("#/"));
    show(
      3,
      imported ? "Import" : "Protect it",
      h("div", { class: "ready-mark", aria: { hidden: "true" } }, "✓"),
      h("h1", { tabindex: -1 }, imported ? "Welcome back" : "Your identity is ready"),
      h(
        "p",
        null,
        "Your fingerprint is ",
        h("strong", { class: "mono fp" }, ctx.names.fingerprintOf(stored.identity.id)),
        ". People you chat with use it to recognise your key.",
      ),
      !imported && stored.backup
        ? h(
            "div",
            { class: "notice", role: "status" },
            h("p", null, h("strong", null, "Save your backup now, "), "somewhere other than this browser. It is the only way to move this identity or get it back."),
            backupButtons(ctx, stored),
            h("p", { class: "hint" }, "Without the passphrase the backup is useless, and with a weak passphrase it can be guessed. Keep both safe and separate. You can also save it later from Key, backup & settings."),
          )
        : null,
      !imported && !stored.backup
        ? h("p", { class: "warn" }, "This identity has no backup and cannot get one. If this browser's data is cleared, you lose it.")
        : null,
      h("div", { class: "wizard-actions" }, h("span"), h("button", { type: "button", class: "primary", on: { click: go } }, pendingRoom ? "Continue to the room" : "Start chatting")),
    );
  }

  welcome();
  return h(
    "div",
    { class: "wizard" },
    h(
      "div",
      { class: "wizard-brand" },
      h("span", { class: "logo big", aria: { hidden: "true" } }),
      h("span", { class: "brand-name" }, "claudelaborate"),
      h("p", null, "End-to-end encrypted group chat"),
    ),
    steps,
    card,
    h(
      "div",
      { class: "wizard-foot" },
      h("p", null, TRUST_TEXT),
      h("details", null, h("summary", null, "What this app cannot protect you from"), limitsSection()),
    ),
  );
}

/** Save and copy buttons for the encrypted backup. */
function backupButtons(ctx: AppContext, stored: StoredIdentity): HTMLElement {
  const text = backupText(stored.backup!);
  const result = h("span", { role: "status", class: "copy-result" });
  return h(
    "p",
    { class: "row" },
    h("button", { type: "button", on: { click: () => download(`claudelaborate-backup-${ctx.names.fingerprintOf(stored.identity.id)}.txt`, text + "\n") } }, "Save backup file"),
    h(
      "button",
      {
        type: "button",
        on: {
          click: async () => {
            result.textContent = (await copyText(text)) ? "Backup copied." : "Copy failed.";
          },
        },
      },
      "Copy backup text",
    ),
    result,
  );
}

/** Stores a new identity, asks for persistent storage, and updates the context. */
async function adopt(ctx: AppContext, stored: StoredIdentity): Promise<void> {
  await ctx.app.setIdentity(stored);
  ctx.stored = stored;
  ctx.names.me = stored.identity.id;
  await requestPersistence();
}

function importIdentityForm(ctx: AppContext, replacing: boolean, onDone?: (stored: StoredIdentity) => void): HTMLElement {
  const text = h("textarea", { rows: 4, spellcheck: false, class: "mono", autocomplete: "off" });
  const file = h("input", { type: "file" });
  const pass = h("input", { type: "password", autocomplete: "current-password" });
  const msg = h("div", { aria: { live: "polite" } });
  const button = h("button", { type: "submit" }, replacing ? "Replace my identity with this backup" : "Import backup");
  file.addEventListener("change", async () => {
    const f = file.files?.[0];
    if (!f) return;
    if (f.size > 20_000) {
      replace(msg, h("p", { class: "error", role: "alert" }, "That file is too large to be a backup."));
      return;
    }
    const bytes = new Uint8Array(await f.arrayBuffer());
    try {
      text.value = backupText(parseBackupInput(bytes));
    } catch (error) {
      replace(msg, h("p", { class: "error", role: "alert" }, (error as Error).message));
    }
  });
  return h(
    "form",
    {
      on: {
        submit: async (event) => {
          event.preventDefault();
          button.disabled = true;
          replace(msg, h("p", null, "Decrypting (a few seconds)…"));
          try {
            const blob = parseBackupInput(text.value);
            const stored = await importBackup(blob, pass.value);
            pass.value = "";
            if (replacing && ctx.stored && ctx.stored.identity.id === stored.identity.id) {
              replace(msg, h("p", { class: "ok" }, "That backup is of the identity you already use. Nothing changed."));
              button.disabled = false;
              return;
            }
            await adopt(ctx, stored);
            text.value = "";
            ctx.announce("Identity imported.");
            if (onDone) onDone(stored);
            else ctx.navigate("#/");
          } catch (error) {
            const code = (error as { code?: string }).code;
            const message = code === "bad_passphrase" ? "Wrong passphrase, or the backup was altered." : code === "bad_backup" ? `Not a valid backup: ${(error as Error).message}` : (error as Error).message;
            replace(msg, h("p", { class: "error", role: "alert" }, message));
            button.disabled = false;
          }
        },
      },
    },
    onDone ? null : h("h2", null, replacing ? "Replace with a backup" : "Import a backup"),
    replacing
      ? h(
          "p",
          { class: "warn" },
          "This replaces your current identity in this browser. Your room list and every room's history on this device are deleted. If the current identity has no backup, it is gone for good.",
        )
      : h("p", null, "Use a backup made by this app (or one in the same format) to use your identity in this browser."),
    field("Backup text", text),
    field("…or backup file", file),
    field("Passphrase", pass),
    button,
    msg,
  );
}

// ------------------------------------------------------------------- home

function home(ctx: AppContext): HTMLElement {
  return h(
    "div",
    { class: "empty-state" },
    h("span", { class: "logo big", aria: { hidden: "true" } }),
    h("h1", { tabindex: -1 }, "Pick a chat"),
    h("p", null, "Choose a chat on the left, or start a new one. Messages are encrypted in this browser before they are sent."),
    ctx.stored && !ctx.stored.backup ? h("p", { class: "warn" }, "This identity has no backup and cannot get one. If this browser's data is cleared, you lose it.") : null,
    h("button", { type: "button", class: "primary", on: { click: () => openNewChat(ctx) } }, icon("plus"), "New chat"),
  );
}

// --------------------------------------------------------------- settings

async function settings(ctx: AppContext): Promise<HTMLElement> {
  const stored = ctx.stored!;
  const sections: HTMLElement[] = [];

  sections.push(
    h(
      "section",
      { class: "card" },
      h("h2", null, "Your key"),
      ownKeyCard(ctx, "Send this to a room admin to be added to a room."),
      identityDetails(ctx, stored.identity.id),
    ),
  );

  // Backup.
  const backupBox = h("section", { class: "card" }, h("h2", null, "Backup"));
  if (stored.backup) {
    backupBox.append(
      h(
        "p",
        null,
        "Your backup is encrypted with your passphrase. It was made when your private keys last existed as bytes (when the identity was created or imported); this page cannot read them out of the browser again.",
      ),
      backupButtons(ctx, stored),
      h("p", { class: "hint" }, "Without the passphrase the backup is useless, and with a weak passphrase it can be guessed. Keep both safe and separate."),
      passphraseTools(ctx, stored),
    );
  } else {
    backupBox.append(
      h(
        "p",
        { class: "warn" },
        "This identity was created without a passphrase, so it has no backup, and none can be made: its private keys exist only inside this browser in a form that cannot be read out, by design. If this browser's data is lost, so is this identity, and you will have to be added to your rooms again under a new key.",
      ),
      h("p", null, "If you need a backup, create a new identity with a passphrase (delete everything below, then set up again) and ask to be re-added to your rooms."),
    );
  }
  sections.push(backupBox);

  // Import / replace.
  sections.push(h("section", { class: "card" }, importIdentityForm(ctx, true)));

  // Nicknames.
  const nickList = h("ul", { class: "nicks" });
  const renderNicks = async () => {
    ctx.names.nicknames = await ctx.app.getNicknames();
    await ctx.names.ensure(ctx.names.nicknames.keys());
    const entries = [...ctx.names.nicknames.entries()].sort((a, b) => a[1].localeCompare(b[1]));
    if (entries.length === 0) replace(nickList, h("li", null, "No nicknames yet. Set them from a room's member list, or below."));
    else
      replace(
        nickList,
        ...entries.map(([id, name]) =>
          h(
            "li",
            null,
            h("strong", { dir: "auto" }, name),
            " ",
            h("span", { class: "mono small" }, ctx.names.fingerprintOf(id)),
            " ",
            h(
              "button",
              {
                type: "button",
                class: "small-btn",
                on: {
                  click: async () => {
                    await ctx.setNickname(id, "");
                    ctx.announce(`Nickname ${name} removed.`);
                    await renderNicks();
                  },
                },
              },
              `Remove ${name}`,
            ),
          ),
        ),
      );
  };
  await renderNicks();
  const addNickId = h("input", { type: "text", spellcheck: false, autocomplete: "off", class: "mono" });
  const addNickSlot = h("div");
  sections.push(
    h(
      "section",
      { class: "card" },
      h("h2", null, "Nicknames"),
      h("p", null, "Names you give to keys. They are stored only in this browser and never sent to the server or to anyone."),
      nickList,
      h(
        "form",
        {
          class: "inline-form",
          on: {
            submit: async (event) => {
              event.preventDefault();
              const value = addNickId.value.trim();
              let id = value;
              try {
                id = value.length === 43 ? value : (await describeBundle(value)).id;
              } catch (error) {
                replace(addNickSlot, h("p", { class: "error", role: "alert" }, (error as Error).message));
                return;
              }
              if (!/^[A-Za-z0-9_-]{43}$/.test(id)) {
                replace(addNickSlot, h("p", { class: "error", role: "alert" }, "Not an identity string or key."));
                return;
              }
              await ctx.names.ensure([id]);
              replace(addNickSlot, nicknameEditor(ctx, id, () => (replace(addNickSlot), void renderNicks())));
              addNickSlot.querySelector("input")?.focus();
            },
          },
        },
        field("Identity string or key", addNickId),
        h("button", { type: "submit" }, "Name this key"),
      ),
      addNickSlot,
    ),
  );

  // Storage.
  const preferences = await ctx.app.getPreferences();
  const keepHistory = h("input", { type: "checkbox", id: "keep-history", checked: preferences.keepHistory });
  const historyMsg = h("span", { role: "status" });
  keepHistory.addEventListener("change", async () => {
    await ctx.app.setPreferences({ ...preferences, keepHistory: keepHistory.checked });
    preferences.keepHistory = keepHistory.checked;
    historyMsg.textContent = keepHistory.checked
      ? " Messages you receive from now on are kept on this device."
      : " Stored messages were deleted. From now on messages stay in memory only and are gone when you close or reload this page.";
  });
  const persisted = await (navigator.storage?.persisted?.().catch(() => false) ?? Promise.resolve(false));
  const storageMsg = h("span", { role: "status" });
  sections.push(
    h(
      "section",
      { class: "card" },
      h("h2", null, "Storage on this device"),
      h(
        "p",
        null,
        persisted
          ? "The browser has agreed to keep this site's data unless you delete it."
          : "The browser has not promised to keep this site's data; it may delete it when space runs low.",
        " ",
        persisted
          ? null
          : h(
              "button",
              {
                type: "button",
                on: {
                  click: async () => {
                    const ok = await requestPersistence();
                    storageMsg.textContent = ok ? "Granted." : "Not granted by the browser.";
                  },
                },
              },
              "Ask again",
            ),
        storageMsg,
      ),
      h(
        "p",
        null,
        "Stored here: your identity (private keys as non-extractable browser keys), your encrypted backup, room keys (also non-extractable), nicknames, room names, and the messages you have received, decrypted. Anyone with access to this browser profile can read those messages.",
      ),
      h(
        "p",
        null,
        keepHistory,
        " ",
        h("label", { for: "keep-history" }, "Keep decrypted messages on this device"),
        historyMsg,
      ),
      h(
        "p",
        { class: "hint" },
        "Turn this off if others can get at this browser profile. Messages are then held in memory only. They cannot be fetched again later: the server keeps only ciphertext, and this device accepts each message once.",
      ),
      dangerZone(ctx),
    ),
  );

  sections.push(limitsSection());
  return page("Key, backup & settings", ...sections);
}

function passphraseTools(ctx: AppContext, stored: StoredIdentity): HTMLElement {
  const check = h("input", { type: "password", autocomplete: "current-password" });
  const checkMsg = h("div", { aria: { live: "polite" } });
  const oldPass = h("input", { type: "password", autocomplete: "current-password" });
  const newPass = h("input", { type: "password", autocomplete: "new-password" });
  const newPass2 = h("input", { type: "password", autocomplete: "new-password" });
  const changeMsg = h("div", { aria: { live: "polite" } });
  return h(
    "div",
    null,
    h(
      "details",
      null,
      h("summary", null, "Check that you remember the passphrase"),
      h(
        "form",
        {
          on: {
            submit: async (event) => {
              event.preventDefault();
              replace(checkMsg, h("p", null, "Checking…"));
              const ok = await checkPassphrase(stored, check.value).catch(() => false);
              check.value = "";
              replace(checkMsg, h("p", { class: ok ? "ok" : "error", role: "status" }, ok ? "Correct: this passphrase opens your backup." : "That passphrase does not open your backup."));
            },
          },
        },
        field("Passphrase", check),
        h("button", { type: "submit" }, "Check"),
        checkMsg,
      ),
    ),
    h(
      "details",
      null,
      h("summary", null, "Change the backup passphrase"),
      h(
        "form",
        {
          on: {
            submit: async (event) => {
              event.preventDefault();
              const problem = checkNewPassphrase(newPass.value, newPass2.value);
              if (problem) {
                replace(changeMsg, h("p", { class: "error", role: "alert" }, problem));
                return;
              }
              replace(changeMsg, h("p", null, "Re-encrypting…"));
              try {
                const blob = await changePassphrase(stored, oldPass.value, newPass.value);
                await ctx.app.setBackup(blob);
                ctx.stored = { ...stored, backup: blob };
                oldPass.value = newPass.value = newPass2.value = "";
                replace(changeMsg, h("p", { class: "ok", role: "status" }, "Passphrase changed. Save the new backup: older backup copies still open with the old passphrase."));
                ctx.announce("Backup passphrase changed.");
              } catch (error) {
                const code = (error as { code?: string }).code;
                replace(changeMsg, h("p", { class: "error", role: "alert" }, code === "bad_passphrase" ? "The current passphrase is wrong." : (error as Error).message));
              }
            },
          },
        },
        field("Current passphrase", oldPass),
        field("New passphrase", newPass, `At least ${MIN_PASSPHRASE} characters.`),
        field("Repeat new passphrase", newPass2),
        h("button", { type: "submit" }, "Change passphrase"),
        changeMsg,
      ),
    ),
  );
}

function dangerZone(ctx: AppContext): HTMLElement {
  const slot = h("div");
  const ask = h(
    "button",
    {
      type: "button",
      class: "danger",
      on: {
        click: () => {
          const yes = h(
            "button",
            {
              type: "button",
              class: "danger",
              on: {
                click: async () => {
                  await ctx.app.wipe();
                  ctx.stored = undefined;
                  ctx.names.me = null;
                  ctx.names.nicknames = new Map();
                  ctx.navigate("#/");
                },
              },
            },
            "Yes, delete everything",
          );
          replace(
            slot,
            h(
              "div",
              { class: "confirm-box", role: "alertdialog", aria: { label: "Confirm deletion" } },
              h("p", null, ctx.stored?.backup ? "This deletes your identity, rooms, history and nicknames from this browser. Without your backup and passphrase the identity cannot be restored." : "This deletes your identity for good: it has no backup."),
              h("p", { class: "row" }, yes, h("button", { type: "button", on: { click: () => (replace(slot), ask.focus()) } }, "Cancel")),
            ),
          );
          yes.focus();
        },
      },
    },
    "Delete everything on this device…",
  );
  return h("div", null, ask, slot);
}

function limitsSection(): HTMLElement {
  return h(
    "section",
    { class: "card limits", id: "limits" },
    h("h2", null, "What this app cannot protect you from"),
    h(
      "ul",
      null,
      h(
        "li",
        null,
        h("strong", null, "This page's code comes from the same server that relays your messages. "),
        "Encryption keeps the server out only while the code you are running is honest. Whoever runs this server could send you a different version of this page that leaks your keys or messages, and you would not notice. If that matters to you, run a client whose code you control.",
      ),
      h(
        "li",
        null,
        "The server sees who is in which room, who sends when, message sizes, and your network address. It cannot read messages or names.",
      ),
      h("li", null, "The server can drop, delay or withhold messages. A gap is shown when a later message refers to one you never received; otherwise it may go unnoticed."),
      h(
        "li",
        null,
        "A key shows nothing about who holds it. Fingerprints help you recognise keys; to be sure, compare the full key with the person out of band. Nicknames are yours alone.",
      ),
      h("li", null, "When you are added to a room, you see its history as the server presents it; the server could show a newcomer a shortened membership log."),
      h(
        "li",
        null,
        "No forward secrecy: if your private keys leak later, together with the server's stored data they decrypt every room epoch you were in.",
      ),
      h("li", null, "Messages you receive are kept decrypted in this browser. Anyone with access to this device and browser profile can read them."),
      h("li", null, "Members (including AI agents) can copy anything they read. Signatures prove to outsiders who sent a message."),
    ),
  );
}

start().catch((error: unknown) => {
  replace(main, h("h1", null, "Something went wrong"), h("p", { class: "error" }, error instanceof Error ? error.message : String(error)));
});
