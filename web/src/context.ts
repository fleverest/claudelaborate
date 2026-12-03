import type { AppStore, StoredIdentity } from "./appstore.js";
import type { Names } from "./names.js";
import type { TimelineItem } from "./timeline.js";

/** Shared state of the running app, passed to every view. */
export interface AppContext {
  app: AppStore;
  stored: StoredIdentity | undefined;
  names: Names;
  /** The server: always the origin this page was loaded from. */
  serverUrl: string;
  /** Re-renders the current route. */
  rerender(): void;
  navigate(hash: string): void;
  /** Announces a short message to screen readers and shows it in the status line. */
  announce(text: string): void;
  setNickname(id: string, name: string): Promise<void>;
  /** Redraws the chat list in the sidebar (soon, not at once). */
  refreshSidebar(): void;
  /** The newest item shown in an open room, for its line in the chat list. */
  noteActivity(room: string, item: TimelineItem): void;
}
