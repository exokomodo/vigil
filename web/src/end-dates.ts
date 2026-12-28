// Says that older entries came to their end date, so that a list never just ends. The server gives the same date if a hold keeps
// them, because an ally may not know of every hold. So the page never says that they are gone for good.

import { escapeHtml, type TimeFormat } from "./readable.js";

export interface DeletedHeartbeats {
  // Null while none was deleted.
  before: number | null;
}

/** The end of a device's heartbeats. `null` or nothing at all means that the server does not know. */
export function deletedHeartbeatsHtml(deleted: DeletedHeartbeats | null | undefined, format: TimeFormat = {}): string {
  if (!deleted || deleted.before === undefined) {
    return `<div class="muted">Whether older heartbeats were deleted: unknown</div>`;
  }
  if (deleted.before === null) return "";
  const day = new Date(deleted.before * 1000).toLocaleDateString(format.locale, {
    dateStyle: "long",
    timeZone: format.timeZone,
  });
  return `<div class="muted">Heartbeats from before ${escapeHtml(day)} are no longer shown. They were deleted on schedule, unless a hold or a law keeps them</div>`;
}
