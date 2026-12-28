// Says that older entries were deleted on schedule, so that a list never just ends.
import { escapeHtml } from "./readable.js";
/** The end of a device's heartbeats. `null` or nothing at all means that the server does not know. */
export function deletedHeartbeatsHtml(deleted, format = {}) {
    if (!deleted || deleted.before === undefined) {
        return `<div class="muted">Whether older heartbeats were deleted: unknown</div>`;
    }
    if (deleted.before === null)
        return "";
    const day = new Date(deleted.before * 1000).toLocaleDateString(format.locale, {
        dateStyle: "long",
        timeZone: format.timeZone,
    });
    return `<div class="muted">Older heartbeats were deleted on schedule, before ${escapeHtml(day)}</div>`;
}
