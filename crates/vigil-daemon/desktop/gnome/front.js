// What the session says is in front. This part needs nothing of GNOME, so that Node.js can test it.

/** A session is idle after this long without input, unless a video or a call keeps it awake. */
export const IDLE_AFTER_MS = 5 * 60 * 1000;

/**
 * @param {object} seen
 * @param {number} seen.idleMs time since the last input
 * @param {boolean|null} seen.keptAwake whether an app keeps the session awake, or null if that could not be read
 * @param {boolean} seen.locked whether the screen is locked
 * @param {{pid: number, class: string|null}|null} seen.window the window with the input focus
 * @returns what `SessionFront` in crates/vigil-daemon/src/usage.rs reads
 */
export function front({idleMs, keptAwake, locked, window}) {
    if (!(idleMs >= 0))
        return 'unknown';
    if (idleMs >= IDLE_AFTER_MS && keptAwake !== true)
        return keptAwake === false ? 'idle' : 'unknown';
    if (locked || window === null)
        return 'nothing';
    if (!(window?.pid > 0))
        return 'unknown';
    return {window: {pid: window.pid, class: window.class || null}};
}
