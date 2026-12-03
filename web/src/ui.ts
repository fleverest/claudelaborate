/**
 * Small presentational helpers shared by the shell and the room view:
 * icons, avatars, and day labels. Icons are same-origin SVG files applied
 * as CSS masks (styles.css), so no markup is built from strings here.
 */
import type { RoomRecord } from "./appstore.js";
import { h } from "./dom.js";

export type IconName = "send" | "info" | "back" | "plus" | "close" | "settings" | "lock";

export const icon = (name: IconName): HTMLElement => h("span", { class: `icon icon-${name}`, aria: { hidden: "true" } });

/** A stable small number for a string, used to pick a colour. */
export function colourIndex(text: string): number {
  let hash = 0;
  for (let i = 0; i < text.length; i++) hash = (hash * 31 + text.charCodeAt(i)) >>> 0;
  return hash % 8;
}

/** Up to two letters from a name: "Project room" -> "PR", "alice" -> "A". */
export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return "#";
  const letters = words.length === 1 ? [...words[0]].slice(0, 1) : [[...words[0]][0], [...words[1]][0]];
  return letters.join("").toUpperCase();
}

/** For a person: their nickname's initials, else the first two characters of the key's fingerprint. */
export const personInitials = (nickname: string | undefined, fingerprint: string): string =>
  nickname ? initials(nickname) : fingerprint.replace(/[^a-z0-9]/gi, "").slice(0, 2).toUpperCase();

/** A round avatar showing `letters`, coloured by `key` (a room or identity id). */
export function avatar(letters: string, key: string, size: "" | "sm" | "xs" = ""): HTMLElement {
  return h("span", { class: `avatar ${size} av-${colourIndex(key)}`, aria: { hidden: "true" } }, letters);
}

/** A room's name on screen: its local label, else a short form of its ID. */
export const roomDisplayName = (record: RoomRecord): string => record.label || `Room ${record.room.slice(0, 6)}`;

/** "Today", "Yesterday", or a date, for separators between days of messages. */
export function dayLabel(ms: number, now = Date.now()): string {
  const day = new Date(ms).toDateString();
  if (day === new Date(now).toDateString()) return "Today";
  if (day === new Date(now - 86_400_000).toDateString()) return "Yesterday";
  return new Date(ms).toLocaleDateString([], { weekday: "long", day: "numeric", month: "long", year: new Date(ms).getFullYear() === new Date(now).getFullYear() ? undefined : "numeric" });
}

/** A short time for lists: the time today, the weekday this week, else a date. */
export function shortTime(ms: number, now = Date.now()): string {
  if (!ms) return "";
  const d = new Date(ms);
  if (d.toDateString() === new Date(now).toDateString()) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (now - ms < 6 * 86_400_000) return d.toLocaleDateString([], { weekday: "short" });
  return d.toLocaleDateString([], { day: "numeric", month: "short" });
}
