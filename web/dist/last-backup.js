// Says in plain words when the server's database was last copied.
import { escapeHtml, isoTime, localTime, timeTitle } from "./readable.js";
const DAY_SECS = 86400;
const UNKNOWN = `<span class="badge badge-warn">Unknown</span>`;
function calendarDay(ts, timeZone) {
    const parts = new Intl.DateTimeFormat("en-US", {
        timeZone,
        calendar: "gregory",
        numberingSystem: "latn",
        year: "numeric",
        month: "numeric",
        day: "numeric",
    }).formatToParts(new Date(ts * 1000));
    const part = (type) => Number(parts.find((p) => p.type === type)?.value);
    return Date.UTC(part("year"), part("month") - 1, part("day")) / (DAY_SECS * 1000);
}
// The reader's days, so that a copy from last night is "yesterday" in the morning.
function dayWords(madeAt, now, timeZone) {
    const days = calendarDay(now, timeZone) - calendarDay(madeAt, timeZone);
    if (days <= 0)
        return "today";
    return days === 1 ? "yesterday" : `${days} days ago`;
}
export function lastBackupHtml(backup, format = {}) {
    const { state, made_at: madeAt, server_unix_ts: now } = backup;
    if (madeAt !== undefined && (state === "recent" || state === "old")) {
        const time = (words) => `<time datetime="${isoTime(madeAt)}" title="${escapeHtml(`${localTime(madeAt, format)}, ${timeTitle(madeAt)}`)}">${words}</time>`;
        if (state === "recent") {
            return `Last backup: ${time(dayWords(madeAt, now, format.timeZone))}.`;
        }
        const age = Math.floor((now - madeAt) / DAY_SECS);
        return `<span class="badge badge-warn">Old</span> The last backup is ${time(`${age} days`)} old. Tell whoever runs the server.`;
    }
    if (state === "not_set_up" || state === "none_found") {
        return `${UNKNOWN} Vigil does not know of a backup. Ask whoever runs the server.`;
    }
    return `${UNKNOWN} Vigil cannot tell when the last backup was made. Tell whoever runs the server.`;
}
