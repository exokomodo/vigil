// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Remembers which tabs a step may open in, such as signing in: those that show an open site or another step, or did so
// a moment ago. It keeps the numbers of tabs and times, and no website.
/** How long after such a page a step may still open. */
const STEP_MS = 10 * 60 * 1000;
export class StepTabs {
    #store;
    /** When each tab went away from such a page, or `null` while it shows one. */
    #tabs;
    constructor(store) {
        this.#store = store;
        this.#tabs = store
            .load()
            .then((stored) => new Map(stored))
            .catch((error) => {
            // A step then opens only after the next page.
            console.error("vigil: tabs not read", error);
            return new Map();
        });
    }
    /** Whether a step may open in this tab now. A time in the future means that the clock was set back. */
    async allows(tabId) {
        const left = (await this.#tabs).get(tabId);
        if (left === undefined)
            return false;
        const age = left === null ? 0 : Date.now() - left;
        return age >= 0 && age <= STEP_MS;
    }
    /** `isOpen` says whether the tab now shows a site that is open, or a step. */
    async show(tabId, isOpen) {
        const tabs = await this.#tabs;
        if (isOpen) {
            await this.#set(tabId, null);
        }
        else if (tabs.get(tabId) === null) {
            await this.#set(tabId, Date.now());
        }
    }
    /** A page in the tab `from` opened the tab `to`. */
    async follow(from, to) {
        const tabs = await this.#tabs;
        const left = tabs.get(from);
        if (left !== undefined && !tabs.has(to))
            await this.#set(to, left ?? Date.now());
    }
    async close(tabId) {
        if ((await this.#tabs).delete(tabId))
            await this.#save();
    }
    async #set(tabId, left) {
        const tabs = await this.#tabs;
        if (tabs.get(tabId) === left)
            return;
        tabs.set(tabId, left);
        await this.#save();
    }
    async #save() {
        const tabs = [...(await this.#tabs)];
        await this.#store.save(tabs).catch((error) => console.error("vigil: tabs not saved", error));
    }
}
