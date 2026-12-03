/**
 * App shell: routing, onboarding (create or import an identity), the room
 * list, settings (key, backup, nicknames, storage, limits).
 */
import "./styles.css";
import { newRoomId } from "chat-client";
import { AppStore, MAX_LABEL, type StoredIdentity } from "./appstore.js";
import type { AppContext } from "./context.js";
import { openDatabase } from "./db.js";
import { copyText, download, field, formatTime, h, replace } from "./dom.js";
import { backupText, changePassphrase, checkNewPassphrase, checkPassphrase, createIdentity, importBackup, MIN_PASSPHRASE, parseBackupInput } from "./identity.js";
import { parseHash, parseJoinInput, roomHash } from "./links.js";
import { describeBundle, Names } from "./names.js";
import { type RoomView, roomView } from "./roomview.js";
import { identityDetails, nicknameEditor, ownKeyCard } from "./widgets.js";

const main = document.getElementById("main") as HTMLElement;
const statusLine = document.getElementById("status") as HTMLElement;
const nav = document.getElementById("nav") as HTMLElement;
// Which build this is: the commit hash, set at build time.
const versionEl = document.getElementById("version");
if (versionEl) versionEl.textContent = typeof __BUILD_VERSION__ === "string" ? `build ${__BUILD_VERSION__}` : "";

let current: RoomView | null = null;
/** Set right after creating an identity, to prompt for saving the backup once. */
let showBackupNotice = false;
let statusTimer: ReturnType<typeof setTimeout> | undefined;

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
  renderNav(ctx);
  if (ctx.stored) await ctx.names.ensure([ctx.stored.identity.id]);
  if (seq !== renderSeq) return;

  if (!ctx.stored) {
    replace(main, onboarding(ctx, route.view === "room" ? route.room : null));
  } else if (route.view === "room") {
    let record = await ctx.app.getRoom(route.room);
    if (!record) {
      // Opened from a link: remember the room and wait to be added.
      if (!route.genesis) {
        // A bare room ID gives nothing to check the room against: the server could show any room it liked.
        replace(
          main,
          h(
            "section",
            null,
            h("h1", { tabindex: -1 }, "This link is incomplete"),
            h(
              "p",
              { class: "warn", role: "alert" },
              "This link has a room ID but not the room's fingerprint, so this app cannot check that the server shows you the room your contact meant. It was not opened.",
            ),
            h("p", null, "Ask whoever sent it for the full link. In their room it is under “Room link and local name”, and looks like …/#/r/<room>.<fingerprint>."),
            h("p", null, h("a", { href: "#/" }, "Go to your rooms")),
          ),
        );
        return;
      }
      record = { room: route.room, label: "", addedAt: Date.now(), status: "pending", lastOpenedAt: Date.now(), genesis: route.genesis };
      await ctx.app.putRoom(record);
    } else if (route.genesis && !record.genesis && record.status === "pending") {
      record = (await ctx.app.updateRoom(route.room, { genesis: route.genesis })) ?? record;
    }
    if (seq !== renderSeq) return;
    if (route.genesis && record.genesis && route.genesis !== record.genesis) {
      // Same room ID, different first entry: not the room this device knows.
      replace(
        main,
        h(
          "section",
          null,
          h("h1", { tabindex: -1 }, "This link does not match your room"),
          h(
            "p",
            { class: "warn", role: "alert" },
            "This link uses the ID of a room you already have, but names a different starting point for it. It was not opened. Ask whoever sent it where it came from.",
          ),
          h("p", null, h("a", { href: roomHash(record.room, record.genesis ?? null) }, "Open the room you already have")),
        ),
      );
      return;
    }
    current = roomView(ctx, record);
    replace(main, current.element);
  } else if (route.view === "settings") {
    replace(main, await settings(ctx));
  } else if (route.view === "about") {
    replace(
      main,
      h("h1", null, "About this app"),
      limitsSection(),
      h(
        "p",
        null,
        "Bringing an AI agent into a room? Point it at ",
        h("span", { class: "mono" }, `${location.origin}/agent`),
        ". That page tells an agent how to join and what to ask you for.",
      ),
      h("p", null, h("a", { href: "#/" }, "Back")),
    );
  } else if (route.view === "invalid") {
    replace(main, h("h1", null, "Not found"), h("p", null, route.reason), h("p", null, h("a", { href: "#/" }, "Go to your rooms")));
  } else {
    replace(main, await home(ctx));
  }
  if (seq === renderSeq) focusHeading();
}

function renderNav(ctx: AppContext): void {
  replace(
    nav,
    ctx.stored ? h("a", { href: "#/" }, "Rooms") : null,
    ctx.stored ? h("a", { href: "#/settings" }, "Key, backup & settings") : null,
  );
}

// ------------------------------------------------------------- onboarding

function onboarding(ctx: AppContext, pendingRoom: string | null): HTMLElement {
  const pass = h("input", { type: "password", autocomplete: "new-password", minlength: MIN_PASSPHRASE });
  const pass2 = h("input", { type: "password", autocomplete: "new-password" });
  const noBackup = h("input", { type: "checkbox", id: "no-backup" });
  const createMsg = h("div", { aria: { live: "polite" } });
  const createBtn = h("button", { type: "submit", class: "primary" }, "Create my identity");
  noBackup.addEventListener("change", () => {
    pass.disabled = pass2.disabled = noBackup.checked;
  });

  const createForm = h(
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
            // From a room link: go straight on to the room. Otherwise show the backup to save.
            if (pendingRoom || !stored.backup) ctx.rerender();
            else {
              showBackupNotice = true;
              ctx.navigate("#/settings");
            }
          } catch (error) {
            replace(createMsg, h("p", { class: "error", role: "alert" }, `Failed: ${(error as Error).message}`));
            createBtn.disabled = false;
          }
        },
      },
    },
    h("h2", null, "New identity"),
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
    createBtn,
    createMsg,
  );

  const importForm = importIdentityForm(ctx, false);

  return h(
    "div",
    { class: "onboarding" },
    h("h1", null, "Set up this browser"),
    pendingRoom
      ? h("p", { class: "notice" }, "You opened a link to a room. First create or import your identity; then you will see what to send to the room's admin.")
      : null,
    h("section", { class: "card" }, createForm),
    h("section", { class: "card" }, importForm),
    limitsSection(),
  );
}

/** Stores a new identity, asks for persistent storage, and updates the context. */
async function adopt(ctx: AppContext, stored: StoredIdentity): Promise<void> {
  await ctx.app.setIdentity(stored);
  ctx.stored = stored;
  ctx.names.me = stored.identity.id;
  await requestPersistence();
}

function importIdentityForm(ctx: AppContext, replacing: boolean): HTMLElement {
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
            ctx.navigate("#/");
          } catch (error) {
            const code = (error as { code?: string }).code;
            const message = code === "bad_passphrase" ? "Wrong passphrase, or the backup was altered." : code === "bad_backup" ? `Not a valid backup: ${(error as Error).message}` : (error as Error).message;
            replace(msg, h("p", { class: "error", role: "alert" }, message));
            button.disabled = false;
          }
        },
      },
    },
    h("h2", null, replacing ? "Replace with a backup" : "Import a backup"),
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

async function home(ctx: AppContext): Promise<HTMLElement> {
  const rooms = await ctx.app.getRooms();
  const label = h("input", { type: "text", maxlength: MAX_LABEL, autocomplete: "off" });
  const joinInput = h("input", { type: "text", autocomplete: "off", spellcheck: false });
  const joinMsg = h("div", { aria: { live: "polite" } });
  const createForm = h(
    "form",
    {
      on: {
        submit: async (event) => {
          event.preventDefault();
          const room = newRoomId();
          await ctx.app.putRoom({ room, label: label.value, addedAt: Date.now(), status: "creating", lastOpenedAt: Date.now() });
          ctx.navigate(roomHash(room));
        },
      },
    },
    h("h2", null, "Create a room"),
    field("Name (optional, only on this device)", label),
    h("button", { type: "submit", class: "primary" }, "Create room"),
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
          ctx.navigate(roomHash(parsed.room, parsed.genesis));
        },
      },
    },
    h("h2", null, "Open a room link"),
    field("Room link", joinInput, "Paste a link someone sent you. Opening it in the browser works too."),
    h("button", { type: "submit" }, "Open"),
    joinMsg,
  );

  const list =
    rooms.length === 0
      ? h("p", null, "No rooms yet.")
      : h(
          "ul",
          { class: "rooms" },
          ...rooms.map((r) =>
            h(
              "li",
              null,
              h("a", { href: roomHash(r.room, r.genesis ?? null), dir: "auto" }, r.label || `Room ${r.room.slice(0, 8)}…`),
              " ",
              h("span", { class: "tag" }, r.status === "pending" ? "waiting to be added" : r.status === "creating" ? "being created" : r.status === "removed" ? "removed" : "member"),
              h("span", { class: "small" }, ` opened ${formatTime(r.lastOpenedAt)}`),
            ),
          ),
        );
  const noBackupWarning = ctx.stored && !ctx.stored.backup ? h("p", { class: "warn" }, "This identity has no backup and cannot get one. If this browser's data is cleared, you lose it.") : null;

  return h(
    "div",
    { class: "home" },
    h("h1", null, "Your rooms"),
    h("p", null, "You are ", h("strong", { class: "mono fp" }, ctx.names.fingerprintOf(ctx.stored!.identity.id)), ". ", h("a", { href: "#/settings" }, "Your key and backup")),
    noBackupWarning,
    list,
    h("section", { class: "card" }, createForm),
    h("section", { class: "card" }, joinForm),
  );
}

// --------------------------------------------------------------- settings

async function settings(ctx: AppContext): Promise<HTMLElement> {
  const stored = ctx.stored!;
  const justCreated = showBackupNotice;
  showBackupNotice = false;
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
    const text = backupText(stored.backup);
    const result = h("span", { role: "status", class: "copy-result" });
    backupBox.append(
      justCreated ? h("p", { class: "notice", role: "status" }, "Identity created. Save your backup now, somewhere other than this browser.") : "",
      h(
        "p",
        null,
        "Your backup is encrypted with your passphrase. It was made when your private keys last existed as bytes (when the identity was created or imported); this page cannot read them out of the browser again.",
      ),
      h(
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
      ),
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
  return h("div", { class: "settings" }, h("h1", null, "Key, backup & settings"), ...sections);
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
