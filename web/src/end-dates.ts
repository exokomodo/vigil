// Says that older entries came to their end date, so that a list never just ends, and which shorter time waits. The server
// gives the same date if a hold keeps them, because an ally may not know of every hold. So the page never says that they
// are gone for good.

import { escapeHtml, type TimeFormat } from "./readable.js";

export interface Deleted {
  // Null while none was deleted.
  before: number | null;
}

export type DeletedHeartbeats = Deleted;

/** What ended for one person. `null` or nothing at all means that the server does not know. */
export interface EntriesDeleted {
  user_id: string;
  events?: Deleted | null;
  check_ins?: Deleted | null;
  access_requests?: Deleted | null;
  suggestions?: Deleted | null;
  log_entries?: Deleted | null;
  time_in_apps?: Deleted | null;
}

export type EntryKind = "events" | "check_ins" | "access_requests" | "suggestions";

/** How long the server keeps some data. */
export interface KeptTime {
  data: string;
  // Null while the data has no end.
  days: number | null;
  next: { days: number; from: number } | null;
}

const ENTRIES: Record<EntryKind, [name: string, some: string]> = {
  events: ["Events", ", except for a few that still matter"],
  check_ins: ["Check-ins", ""],
  access_requests: ["Requests", ", except for those that are still open"],
  suggestions: ["Suggestions", ", except for those that are still open"],
};

const KEPT: Record<string, string> = {
  time_in_apps: "Time in apps and websites",
  heartbeats: "Heartbeats, the regular reports of a device",
  entries: "Events, check-ins, answered requests and suggestions, and most log entries",
};

function dayText(ts: number, format: TimeFormat): string {
  return new Date(ts * 1000).toLocaleDateString(format.locale, { dateStyle: "long", timeZone: format.timeZone });
}

function deletedText(name: string, some: string, deleted: Deleted | null | undefined, format: TimeFormat): string {
  if (!deleted || deleted.before === undefined) {
    return `Whether older ${name.toLowerCase()} were deleted: unknown`;
  }
  if (deleted.before === null) return "";
  return `${name} from before ${dayText(deleted.before, format)} are no longer shown${some}. They were deleted on schedule, unless a hold or a law keeps them`;
}

const line = (text: string): string => (text === "" ? "" : `<div class="muted">${escapeHtml(text)}</div>`);

/** The end of a device's heartbeats. */
export function deletedHeartbeatsHtml(deleted: Deleted | null | undefined, format: TimeFormat = {}): string {
  return line(deletedText("Heartbeats", "", deleted, format));
}

/** What stands below a list of this kind about one person. */
export function deletedEntriesHtml(kind: EntryKind, deleted: EntriesDeleted | undefined, format: TimeFormat = {}): string {
  return line(deletedText(...ENTRIES[kind], deleted?.[kind], format));
}

/** What stands below a list of this kind about several people. A name is said only where they differ. */
export function deletedOfAllHtml(
  kind: EntryKind,
  users: { id: string; display_name: string }[],
  deleted: EntriesDeleted[] | undefined,
  format: TimeFormat = {}
): string {
  const texts = users.map(({ id }) =>
    deletedText(...ENTRIES[kind], deleted?.find(({ user_id }) => user_id === id)?.[kind], format)
  );
  if (new Set(texts).size <= 1) return line(texts[0] ?? "");
  return users.map(({ display_name }, i) => line(texts[i] === "" ? "" : `${display_name}: ${texts[i]}`)).join("");
}

/** `text` for an empty list, unless something may have been in it that ended. */
export function emptyListText(text: string, deleted: (Deleted | null | undefined)[]): string {
  return deleted.every((one) => one?.before === null) ? text : "There is nothing newer to show.";
}

/** How long everything is kept now. */
export function keptTimesHtml(kept: KeptTime[] | undefined): string {
  if (!kept) return `<p class="muted">How long data is kept is unknown, because it could not be loaded.</p>`;
  const rows = kept.map(({ data, days }) => {
    const time = days === null ? "no end" : `${days} days`;
    return `<li>${escapeHtml(KEPT[data] ?? data)}: <strong>${escapeHtml(time)}</strong></li>`;
  });
  return `<ul>${rows.join("")}</ul>
    <p class="muted">Silent periods of a device have no end while the record exists. Entries that are still needed stay longer, such as open requests and log entries about releases and allies. Nothing that a hold keeps is deleted.</p>`;
}

/** The shorter times that wait, or an empty text if there is none. */
export function shorterTimesHtml(kept: KeptTime[] | undefined, format: TimeFormat = {}): string {
  const waiting = (kept ?? []).flatMap(({ data, next }) =>
    next === null
      ? []
      : [`<li>${escapeHtml(KEPT[data] ?? data)}: ${next.days} days, from ${escapeHtml(dayText(next.from, format))} at the earliest</li>`]
  );
  if (waiting.length === 0) return "";
  return `<strong>Older data will be deleted.</strong> Whoever runs this Vigil server set how long some data is kept, for everybody on it. This can be shorter than until now:
    <ul>${waiting.join("")}</ul>
    What is older is deleted then and cannot be brought back. The person whose record it is can save a copy before that, on their own page.`;
}
