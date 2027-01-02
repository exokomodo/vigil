// Writes a copy of a person's record as a page to read and as a file for programs. Everything in it was written by a
// device, the person or an ally, so every text is escaped. The page has no script and loads nothing.

import {
  deviceLabels,
  escapeHtml,
  eventKindHtml,
  formatDuration,
  localTime,
  scopeText,
  type TimeFormat,
} from "./readable.js";

export type Row = Record<string, unknown>;

export interface CopiedPart {
  name: string;
  /** False if some of its rows could not be loaded. */
  is_complete: boolean;
  rows: Row[];
}

export interface LeftOut {
  what: string;
  why: string;
}

export interface PrivateNotes {
  ally: string;
  notes: number;
}

export interface RecordCopy {
  started_at: number;
  parts: CopiedPart[];
  left_out: LeftOut[];
  private_notes: PrivateNotes[];
}

/** The part that says what was deleted because of its age. */
const DELETED = "deleted_on_schedule";

/** The field of a row that names those that the server could not read. */
const UNREADABLE = "could_not_be_read";

/** More columns than this do not fit on a printed page. */
const MOST_COLUMNS = 7;

/** The title of each part, and what a reader should know about it. */
const PARTS: Record<string, [string, string?]> = {
  person: ["You"],
  allies: ["Your allies", "Those who can see your record now."],
  invitations_to_help_you: ["Whom your allies invited to help you", "Those who had not accepted when the copy was made."],
  former_allies: ["Allies whose account was deleted", "What they did is in this record, without their name."],
  ally_sign_in_changes: ["Changes to how your allies sign in", "New passwords, recovery codes and sign-ins turned off, of those who can see your record now."],
  devices: ["Your devices"],
  devices_set_up_again: ["Devices that were set up again"],
  dns_profiles: ["DNS profiles of your devices", "The server keeps no address of a profile, so none is here."],
  held_passcodes: ["Passcodes that an ally holds", "Who holds which kind. The server does not have the passcodes."],
  silent_periods: ["Silent periods", "Times when a device was not heard from although a heartbeat was due."],
  pauses_of_content_analysis: ["Times without content analysis"],
  findings: ["Findings", "Where reports of your devices do not fit together."],
  events: ["Events"],
  check_ins: ["Check-ins"],
  access_requests: ["Requests for access"],
  suggestions: ["Your suggestions of what to block"],
  releases: ["Requests to release a device or change who can"],
  release_signatures: ["Signatures for these requests"],
  leaving_alone: ["Leaving alone", "The notices that your devices sent about it."],
  leaving_alone_seen: ["Allies who have seen that you are leaving alone"],
  leaving_alone_last_report: ["What your devices last said about leaving alone"],
  grants: ["What was allowed", "Pauses, travel windows and sites or apps that an ally opened for you."],
  rules: ["Your rules", "Every version, with everything in it."],
  lists_of_sites: ["Lists of sites that an ally uploaded"],
  time_in_apps: ["Time in apps", "Added up for each day. The file for programs has every hour."],
  hours_with_unknown_apps: [
    "Time in unknown apps",
    "How long a device ran and could not tell which app was in use. Added up for each day. The file for programs has every hour.",
  ],
  limits_and_blocks: ["Limits that were reached and apps that were blocked"],
  goals: ["Your goals", "The most time a day that you want to spend in a kind of app. No page of Vigil shows them to your allies."],
  record_views: ["Who opened your record", "Days in UTC. There is no time of day."],
  weekly_reviews: ["Who reviewed your weeks", "If there is no day, the ally had not reviewed the week when this copy was made."],
  weekly_summaries: ["Weekly summaries for your allies"],
  apple_management: ["Management of Apple devices"],
  apple_commands: ["Commands to Apple devices"],
  apple_wake_ups: ["Wake-ups of Apple devices", "Pushes through Apple that ask a device to fetch a waiting command, until it does."],
  log: [
    "The log",
    "What was done, by whom and when. For visits and reviews by an ally there is only the day, in UTC.",
  ],
  journal: ["Journals of your devices"],
  heartbeats: ["Heartbeats"],
  [DELETED]: ["What was deleted because of its age"],
};

/** Parts with so many rows that the page only counts them. */
const ONLY_COUNTED = new Set(["journal", "heartbeats"]);

const LABELS: Record<string, string> = {
  at: "When",
  by: "Done by",
  by_ally: "Ally",
  by_id: "Done by (ID)",
  about_id: "About (ID)",
  id: "ID",
  grant_id: "Grant",
  release_id: "Release",
  udid: "Apple device ID",
  sha256: "Check value",
  reported_rules_sha256: "Check value of the rules in use",
  utc_offset_min: "Minutes ahead of UTC",
};

/** Fields with a name from a fixed list, such as `USER_LOGIN`. */
const NAMES = new Set(["action", "cause", "difference", "kind", "left_alone", "role", "state", "status", "step", "way", "what"]);

export function partTitle(name: string): string {
  return Object.hasOwn(PARTS, name) ? PARTS[name][0] : words(name);
}

function words(name: string): string {
  const text = name.replaceAll("_", " ");
  return text === "" ? "(no name)" : text[0].toUpperCase() + text.slice(1);
}

function label(field: string): string {
  if (Object.hasOwn(LABELS, field)) return LABELS[field];
  return words(field.replace(/_(at|sec|day|device_id)$/, (end) => (end === "_device_id" ? "_device" : "")));
}

type DeviceName = (id: string) => string;

/** A value inside rules, health reports and other details, with every name in it. */
function detailHtml(value: unknown, format: TimeFormat, field = ""): string {
  if (value === null || value === undefined) return "no value";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "number" && /(_at|_ts|^not_before)$/.test(field)) return escapeHtml(localTime(value, format));
  if (typeof value !== "object") return value === "" ? "empty" : escapeHtml(String(value));
  if (Array.isArray(value)) {
    if (value.length === 0) return "none";
    if (value.every((item) => typeof item !== "object")) return value.map((item) => detailHtml(item, format)).join(", ");
    return `<ul>${value.map((item) => `<li>${detailHtml(item, format)}</li>`).join("")}</ul>`;
  }
  const entries = Object.entries(value);
  if (entries.length === 0) return "none";
  const rows = entries.map(([name, item]) => `<dt>${escapeHtml(words(name))}</dt><dd>${detailHtml(item, format, name)}</dd>`);
  return `<dl>${rows.join("")}</dl>`;
}

function dayOf(ts: number): string {
  return new Date(ts * 1000).toISOString().slice(0, 10);
}

function cellHtml(part: string, row: Row, field: string, device: DeviceName, format: TimeFormat): string {
  const unreadable = row[UNREADABLE];
  if (Array.isArray(unreadable) && unreadable.includes(field)) return "<strong>Could not be read</strong>";
  const value = row[field];
  if (value === null || value === undefined) return "—";
  if (typeof value === "number") {
    if (field === "at" && row.day_only === true) return escapeHtml(dayOf(value));
    if (field === "at" || field.endsWith("_at")) return escapeHtml(localTime(value, format));
    if (field.endsWith("_sec")) return escapeHtml(formatDuration(value));
  }
  if (typeof value === "string") {
    if (field.endsWith("device_id")) return escapeHtml(device(value));
    if (part === "events" && field === "kind") return eventKindHtml(value, row.details);
    if (NAMES.has(field)) return escapeHtml(words(value.toLowerCase()));
    if (field === "asked_for") return escapeHtml(scopeText(value) ?? value);
  }
  return detailHtml(value, format, field);
}

/** Only these fields of the rows, with the numbers in `sum` added up over rows that have the same others. */
function addUp(rows: Row[], same: string[], sum: string): Row[] {
  const totals = new Map<string, Row>();
  for (const row of rows) {
    const key = JSON.stringify(same.map((field) => row[field]));
    const total = totals.get(key) ?? { ...Object.fromEntries(same.map((field) => [field, row[field]])), [sum]: 0 };
    const broken = [total[UNREADABLE], row[UNREADABLE]].flatMap((names) => (Array.isArray(names) ? names : []));
    if (broken.length > 0) total[UNREADABLE] = broken;
    total[sum] = Number(total[sum]) + Number(row[sum]);
    totals.set(key, total);
  }
  return [...totals.values()].sort((a, b) => String(a.day).localeCompare(String(b.day)));
}

function rowsForPage(part: CopiedPart): Row[] {
  if (part.name === "time_in_apps") {
    return addUp(part.rows, ["day", "device_id", "app", "website", "category"], "used_sec");
  }
  if (part.name === "hours_with_unknown_apps") return addUp(part.rows, ["day", "device_id"], "unknown_sec");
  return part.rows;
}

function rowsHtml(part: string, rows: Row[], device: DeviceName, format: TimeFormat): string {
  const fields = [...new Set(rows.flatMap((row) => Object.keys(row)))].filter(
    (field) => field !== UNREADABLE && field !== "day_only"
  );
  const cell = (row: Row, field: string): string => cellHtml(part, row, field, device, format);
  const isEmpty = (field: string): boolean => rows.every((row) => cell(row, field) === "—");
  const shown = fields.filter((field) => !isEmpty(field));
  const empty = fields.filter(isEmpty).map((field) => escapeHtml(label(field)));
  const note = empty.length === 0 ? "" : `<p class="small">Nothing is stored here for: ${empty.join(", ")}.</p>`;
  if (shown.length <= MOST_COLUMNS) {
    const head = shown.map((field) => `<th scope="col">${escapeHtml(label(field))}</th>`).join("");
    const body = rows.map((row) => `<tr>${shown.map((field) => `<td>${cell(row, field)}</td>`).join("")}</tr>`);
    return `<div class="wide"><table><thead><tr>${head}</tr></thead><tbody>${body.join("\n")}</tbody></table></div>${note}`;
  }
  const cards = rows.map((row) => {
    const lines = shown.map((field) => `<dt>${escapeHtml(label(field))}</dt><dd>${cell(row, field)}</dd>`);
    return `<dl class="entry">${lines.join("")}</dl>`;
  });
  return `${cards.join("\n")}${note}`;
}

function incompleteHtml(part: CopiedPart): string {
  if (part.is_complete) return "";
  return `<p class="problem"><strong>This part is not complete.</strong> The rest could not be loaded when the copy was made, so what is missing is unknown.</p>`;
}

function partHtml(part: CopiedPart, device: DeviceName, format: TimeFormat): string {
  const about = Object.hasOwn(PARTS, part.name) ? PARTS[part.name][1] : undefined;
  let body: string;
  if (part.rows.length === 0) {
    body = part.is_complete ? "<p>Nothing is stored.</p>" : "";
  } else if (ONLY_COUNTED.has(part.name)) {
    body = `<p>${part.rows.length} entries. They are not on this page, because there are so many. The file for programs has every one.</p>`;
  } else {
    body = rowsHtml(part.name, rowsForPage(part), device, format);
  }
  return `<section><h2>${escapeHtml(partTitle(part.name))}</h2>
${about === undefined ? "" : `<p class="small">${escapeHtml(about)}</p>`}
${incompleteHtml(part)}${body}</section>`;
}

/** The kinds of entries that end, and which of them stay. */
const ENTRIES: Record<string, [name: string, some: string]> = {
  events: ["Events", ", except for a few that still matter"],
  check_ins: ["Check-ins", ""],
  access_requests: ["Requests for access", ", except for those that were still open"],
  suggestions: ["Suggestions of what to block", ", except for those that were still open"],
  log_entries: ["Entries of the log", ", except for those about releases, allies, end dates, holds and deletions"],
};

const UNLESS_KEPT = "They were deleted on schedule, unless a hold or a law keeps them.";

function deletedLine(row: Row, device: DeviceName, format: TimeFormat): string {
  const before = typeof row.before_at === "number" ? localTime(row.before_at, format) : undefined;
  if (row.what === "heartbeats") {
    const name = typeof row.device_id === "string" ? device(row.device_id) : "an unknown device";
    if (row.is_known !== true) return `Heartbeats of ${name}: it is unknown whether older ones were deleted.`;
    if (before === undefined) return `Heartbeats of ${name}: none were deleted because of their age.`;
    return `Heartbeats of ${name} from before ${before} are not in this copy, except for a few that are still needed. ${UNLESS_KEPT}`;
  }
  if (row.what === "time_in_apps") {
    if (row.is_known !== true) return "Time in apps: it is unknown whether older days were deleted.";
    if (typeof row.before_day !== "string") return "Time in apps: none was deleted because of its age.";
    return `Time in apps from days before ${row.before_day} is not in this copy, if there was any. It was deleted on schedule, unless a hold or a law keeps it.`;
  }
  if (typeof row.what === "string" && Object.hasOwn(ENTRIES, row.what)) {
    const [name, some] = ENTRIES[row.what];
    if (row.is_known !== true) return `${name}: it is unknown whether older ones were deleted.`;
    if (before === undefined) return `${name}: none were deleted because of their age.`;
    return `${name} from before ${before} are not in this copy${some}. ${UNLESS_KEPT}`;
  }
  if (row.what === "sign_ins" && before !== undefined) {
    return `Sign-ins and codes that ended before ${before} were deleted on schedule, unless a hold or a law keeps them. The log still says when you signed in.`;
  }
  if (row.what === "use_times" && before !== undefined) {
    return `The exact times at which something that an ally allowed ended after you used it, if that was before ${before}, were deleted on schedule, unless a hold or a law keeps them. The day is still in this copy.`;
  }
  return `Something else was deleted: ${JSON.stringify(row)}`;
}

function deletedHtml(copy: RecordCopy, device: DeviceName, format: TimeFormat): string {
  const part = copy.parts.find(({ name }) => name === DELETED);
  const title = `<h2>${escapeHtml(partTitle(DELETED))}</h2>`;
  if (part === undefined || !part.is_complete) {
    return `<section>${title}<p class="problem"><strong>Unknown.</strong> What was deleted could not be loaded when the copy was made.</p></section>`;
  }
  const lines = part.rows.map((row) => `<li>${escapeHtml(deletedLine(row, device, format))}</li>`);
  return `<section>${title}<ul>${lines.join("\n")}</ul>
<p>Nothing else in your record is deleted because of its age.</p></section>`;
}

function notesHtml(notes: PrivateNotes[]): string {
  if (notes.length === 0) return "<p>When this copy was made, no ally had written a private note about you.</p>";
  const lines = notes.map(
    ({ ally, notes: count }) => `<li>${escapeHtml(ally)}: ${count === 1 ? "1 private note" : `${count} private notes`}</li>`
  );
  return `<p>Your allies wrote private notes about you. They are not in this copy. You can ask an ally to show you theirs.</p><ul>${lines.join("")}</ul>`;
}

/** Rows with something that the server could not read, by the title of their part. */
function problemsHtml(copy: RecordCopy): string {
  const lines = copy.parts.flatMap((part) => {
    const broken = part.rows.filter((row) => row[UNREADABLE] !== undefined).length;
    const title = escapeHtml(partTitle(part.name));
    return [
      ...(part.is_complete ? [] : [`<li>${title}: not complete, because the rest could not be loaded.</li>`]),
      ...(broken === 0 ? [] : [`<li>${title}: ${broken} with something that could not be read. It is marked there.</li>`]),
    ];
  });
  if (lines.length === 0) return "";
  return `<section class="problem"><h2>What could not be read</h2><ul>${lines.join("")}</ul></section>`;
}

const STYLE = `body { font-family: system-ui, sans-serif; line-height: 1.5; max-width: 70rem; margin: 0 auto; padding: 1rem; }
section { margin-block: 2rem; }
h2 { border-block-start: 2px solid; padding-block-start: 0.5rem; }
.wide { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
th, td { border: 1px solid; padding: 0.3rem 0.5rem; text-align: start; vertical-align: top; overflow-wrap: anywhere; }
dl { margin: 0; }
dt { font-weight: 700; }
dd { margin: 0 0 0.25rem 1rem; overflow-wrap: anywhere; white-space: pre-line; }
.entry { border: 1px solid; padding: 0.5rem 0.75rem; margin-block: 0.75rem; }
.small { font-size: 0.9rem; }
.problem { border: 3px solid; padding: 0.5rem 0.75rem; }
code { font-size: 0.85em; }`;

/** The page to read. */
export function copyPage(copy: RecordCopy, format: TimeFormat = {}): string {
  const rowsOf = (name: string): Row[] => copy.parts.find((part) => part.name === name)?.rows ?? [];
  const device = deviceLabels(rowsOf("devices").map(({ id, name }) => ({ id: String(id), name: String(name ?? "") })));
  const zone = format.timeZone ?? new Intl.DateTimeFormat().resolvedOptions().timeZone;
  const leftOut = copy.left_out.map(({ what, why }) => `<li><strong>${escapeHtml(what)}.</strong> ${escapeHtml(why)}</li>`);
  const parts = copy.parts.filter(({ name }) => name !== DELETED).map((part) => partHtml(part, device, format));
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="referrer" content="no-referrer">
<title>Copy of a Vigil record</title>
<style>${STYLE}</style>
</head>
<body>
<h1>Copy of your Vigil record</h1>
<p>Started on ${escapeHtml(localTime(copy.started_at, format))}. Times are in the time zone ${escapeHtml(zone)}, unless it says UTC. A dash (—) means that nothing is stored.</p>
<p><strong>This file is not locked.</strong> Whoever has it can read everything in it. No ally, partner or employer may demand it from you.</p>
${problemsHtml(copy)}
${deletedHtml(copy, device, format)}
<section><h2>What is not in this copy</h2><ul>${leftOut.join("\n")}</ul></section>
<section><h2>Private notes of your allies</h2>${notesHtml(copy.private_notes)}</section>
${parts.join("\n")}
</body>
</html>
`;
}

/** The file for programs. It has every row as the server sent it. */
export function copyFile(copy: RecordCopy): string {
  const { started_at, left_out, private_notes, parts } = copy;
  return JSON.stringify(
    {
      format: "vigil-record-copy",
      version: 1,
      started_at,
      is_complete: parts.every((part) => part.is_complete),
      left_out,
      private_notes,
      parts,
    },
    null,
    2
  );
}
