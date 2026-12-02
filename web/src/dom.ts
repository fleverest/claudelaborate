/**
 * The only way this app builds DOM. Text goes in as text nodes
 * (`document.createTextNode`), never as HTML; there is no innerHTML,
 * insertAdjacentHTML, document.write or HTML templating anywhere. Attribute
 * names are fixed in code; values from untrusted sources only ever land in
 * text nodes, `value`, or the attributes allowed below, none of which can
 * carry script (no `href`/`src`/`on*`/`style` from data).
 */

type Child = Node | string | number | null | undefined | false;

export interface Props {
  class?: string;
  id?: string;
  type?: string;
  name?: string;
  for?: string;
  role?: string;
  title?: string;
  placeholder?: string;
  autocomplete?: string;
  value?: string;
  rows?: number;
  readonly?: boolean;
  disabled?: boolean;
  required?: boolean;
  checked?: boolean;
  hidden?: boolean;
  tabindex?: number;
  minlength?: number;
  maxlength?: number;
  spellcheck?: boolean;
  dir?: "auto" | "ltr" | "rtl";
  lang?: string;
  /** Only for in-app routes ("#/…") and this origin; checked below. */
  href?: string;
  /** aria-* and data-* attributes, by suffix. */
  aria?: Record<string, string>;
  on?: { [K in keyof HTMLElementEventMap]?: (event: HTMLElementEventMap[K]) => void };
}

const BOOLEAN = new Set(["readonly", "disabled", "required", "checked", "hidden"]);

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Props | null = null, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null) continue;
      if (key === "on") {
        for (const [event, handler] of Object.entries(value as Record<string, EventListener>)) el.addEventListener(event, handler);
      } else if (key === "aria") {
        for (const [name, v] of Object.entries(value as Record<string, string>)) el.setAttribute(`aria-${name}`, v);
      } else if (key === "value") {
        (el as unknown as HTMLInputElement).value = String(value);
      } else if (key === "checked") {
        (el as unknown as HTMLInputElement).checked = Boolean(value);
      } else if (key === "href") {
        const href = String(value);
        if (!href.startsWith("#")) throw new Error("only in-app links are allowed");
        el.setAttribute("href", href);
      } else if (BOOLEAN.has(key)) {
        if (value) el.setAttribute(key, "");
      } else if (key === "class") {
        el.className = String(value);
      } else {
        el.setAttribute(key, String(value));
      }
    }
  }
  append(el, ...children);
  return el;
}

export function append(parent: Node, ...children: Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
  }
}

export function replace(parent: Element, ...children: Child[]): void {
  parent.replaceChildren();
  append(parent, ...children);
}

let idCounter = 0;
export const uid = (prefix: string): string => `${prefix}-${++idCounter}`;

/** A labelled form field: <label for> + control + optional hint, wired with aria-describedby. */
export function field(label: string, control: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement, hint?: Child): HTMLDivElement {
  if (!control.id) control.id = uid("f");
  const hintEl = hint ? h("p", { class: "hint", id: uid("h") }, hint) : null;
  if (hintEl) control.setAttribute("aria-describedby", hintEl.id);
  return h("div", { class: "field" }, h("label", { for: control.id }, label), control, hintEl);
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Offers bytes or text as a file download through a short-lived object URL. */
export function download(name: string, data: string, type = "text/plain"): void {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement("a");
  a.setAttribute("href", url);
  a.setAttribute("download", name);
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function formatTime(ms: number): string {
  if (!ms) return "";
  const d = new Date(ms);
  const sameDay = new Date().toDateString() === d.toDateString();
  return sameDay ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleString([], { dateStyle: "short", timeStyle: "short" });
}
