// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Remembers which tabs a step may open in, such as signing in: those that show an open site or another step, or did so
// a moment ago. It keeps the numbers of tabs and times, and no website.

/** How long after such a page a step may still open. */
const STEP_MS = 10 * 60 * 1000;

/** Where the tabs are kept while the background script is stopped. The browser empties it when it closes. */
export interface TabStore {
  load(): Promise<unknown>;
  save(tabs: [number, number | null][]): Promise<void>;
}

export class StepTabs {
  readonly #store: TabStore;
  /** When each tab went away from such a page, or `null` while it shows one. */
  readonly #tabs: Promise<Map<number, number | null>>;

  constructor(store: TabStore) {
    this.#store = store;
    this.#tabs = store
      .load()
      .then((stored) => new Map(stored as [number, number | null][] | undefined))
      .catch((error: unknown) => {
        // A step then opens only after the next page.
        console.error("vigil: tabs not read", error);
        return new Map<number, number | null>();
      });
  }

  /** Whether a step may open in this tab now. A time in the future means that the clock was set back. */
  async allows(tabId: number): Promise<boolean> {
    const left = (await this.#tabs).get(tabId);
    if (left === undefined) return false;
    const age = left === null ? 0 : Date.now() - left;
    return age >= 0 && age <= STEP_MS;
  }

  /** `isOpen` says whether the tab now shows a site that is open, or a step. */
  async show(tabId: number, isOpen: boolean): Promise<void> {
    const tabs = await this.#tabs;
    if (isOpen) {
      await this.#set(tabId, null);
    } else if (tabs.get(tabId) === null) {
      await this.#set(tabId, Date.now());
    }
  }

  /** A page in the tab `from` opened the tab `to`. */
  async follow(from: number, to: number): Promise<void> {
    const tabs = await this.#tabs;
    const left = tabs.get(from);
    if (left !== undefined && !tabs.has(to)) await this.#set(to, left ?? Date.now());
  }

  async close(tabId: number): Promise<void> {
    if ((await this.#tabs).delete(tabId)) await this.#save();
  }

  async #set(tabId: number, left: number | null): Promise<void> {
    const tabs = await this.#tabs;
    if (tabs.get(tabId) === left) return;
    tabs.set(tabId, left);
    await this.#save();
  }

  async #save(): Promise<void> {
    const tabs = [...(await this.#tabs)];
    await this.#store.save(tabs).catch((error: unknown) => console.error("vigil: tabs not saved", error));
  }
}
