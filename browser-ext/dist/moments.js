// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Counts how often a search was blocked in a short while, so that the block page can change its words. It keeps the
// times and nothing else: no search and no website.
/** After this long without a blocked search, the next one is the first again. */
const QUIET_MS = 30 * 60_000;
/** One search can be blocked several times: by its tab, its document and its frames. */
const SAME_MS = 10_000;
function readTimes(stored) {
    return Array.isArray(stored) && stored.every((time) => Number.isFinite(time)) ? stored : [];
}
export class Moments {
    #store;
    /** One after the other, because the tab and its document ask at the same time. */
    #work = Promise.resolve();
    constructor(store) {
        this.#store = store;
    }
    /** Counts a blocked search. It is the first one if the times cannot be read or saved. */
    count() {
        return this.#change((times, quiet, now) => {
            if (quiet > SAME_MS)
                return [...times, now].slice(-3);
            return [...times.slice(0, -1), now];
        }).then((times) => (times.length >= 3 ? 3 : times.length === 2 ? 2 : 1));
    }
    /** Deletes the times once they no longer matter. */
    async forget() {
        await this.#change((times) => times);
    }
    /** Saves what `next` makes of the times that still matter, and returns it. Empty if that failed. */
    #change(next) {
        const changed = this.#work.then(async () => {
            const now = Date.now();
            const stored = readTimes(await this.#store.load());
            // The clock may have been set back.
            const quiet = Math.abs(now - (stored.at(-1) ?? -Infinity));
            const times = next(quiet < QUIET_MS ? stored : [], quiet, now);
            if (times.length > 0 || stored.length > 0)
                await this.#store.save(times);
            return times;
        });
        const done = changed.catch((error) => {
            console.error("vigil: blocked searches not counted", error);
            return [];
        });
        this.#work = done;
        return done;
    }
}
