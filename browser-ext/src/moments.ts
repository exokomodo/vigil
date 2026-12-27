// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Counts how often a search was blocked in a short while, so that the block page can change its words. It keeps the
// time of the last one, once for each that counts, and nothing else: no search and no website.

/** The first, the second, the third, or a later time in a short while. */
export type Moment = 1 | 2 | 3 | 4;

export interface TimesStore {
  /** What `save` was given last, whatever is stored there now. */
  load(): Promise<unknown>;
  save(times: number[]): Promise<void>;
}

/** One search can be blocked several times: by its tab, its document and its frames. */
const SAME_MS = 10_000;

const MOMENTS: readonly Moment[] = [1, 2, 3, 4];

function readTimes(stored: unknown): number[] {
  return Array.isArray(stored) && stored.every((time) => Number.isFinite(time)) ? stored : [];
}

export class Moments {
  readonly #store: TimesStore;
  /** One after the other, because the tab and its document ask at the same time. */
  #work: Promise<unknown> = Promise.resolve();

  constructor(store: TimesStore) {
    this.#store = store;
  }

  /**
   * Counts a blocked search. It is the first one after `quietMinutes` without one, and if the times cannot be read or
   * saved.
   */
  count(quietMinutes: number): Promise<Moment> {
    return this.#change(quietMinutes, (times, quiet, now) => {
      const count = quiet > SAME_MS ? times.length + 1 : times.length;
      // The earlier times are not needed, and could be older than a day.
      return Array<number>(Math.min(count, MOMENTS.length)).fill(now);
    }).then((times) => MOMENTS[times.length - 1] ?? 1);
  }

  /** Deletes the times once they no longer matter. */
  async forget(quietMinutes: number): Promise<void> {
    await this.#change(quietMinutes, (times) => times);
  }

  /** Saves what `next` makes of the times that still matter, and returns it. Empty if that failed. */
  #change(
    quietMinutes: number,
    next: (times: number[], quiet: number, now: number) => number[],
  ): Promise<number[]> {
    const changed = this.#work.then(async () => {
      const now = Date.now();
      const stored = readTimes(await this.#store.load());
      // The clock may have been set back.
      const quiet = Math.abs(now - (stored.at(-1) ?? -Infinity));
      const times = next(quiet < quietMinutes * 60_000 ? stored : [], quiet, now);
      if (times.length > 0 || stored.length > 0) await this.#store.save(times);
      return times;
    });
    const done = changed.catch((error: unknown) => {
      console.error("vigil: blocked searches not counted", error);
      return [];
    });
    this.#work = done;
    return done;
  }
}
