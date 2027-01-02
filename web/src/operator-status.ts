// Words the server's status for whoever runs it. Everything here is about the server and nobody's record.

import { type TimeFormat, formatDuration, localTime } from "./readable.js";

type CheckState = "ok" | "failing" | "unknown";

export interface ServerStatus {
  version: string;
  server_unix_ts: number;
  started_at: number;
  checks: Record<string, CheckState>;
  last_sweep_at: number | null;
  deletions: CheckState;
  /** Whether a backup that is restored would bring back a record or an account that was deleted. */
  deletion_list: string;
  database_bytes: number;
  alerts: { delivered: number; failed: number; dropped: number; waiting: number };
  // `made_at` is there only with the states "recent" and "old".
  last_backup: { state: string; made_at?: number };
  /** Null if the server fetches no lists of sites. */
  list_sources: ListSourceStatus[] | null;
  /** When the list that devices can get was made. Null if there is none. */
  list_made_at: number | null;
  /** Whether the last attempt to make a newer one failed. */
  list_remake_failed: boolean;
  /** Missing from a server older than this console. */
  apple_push?: ApplePushStatus;
}

/** Whether managed Apple devices are woken with a push when a command waits. */
export interface ApplePushStatus {
  configured: boolean;
  /** "not_configured", "valid", "expires_soon" or "expired". */
  certificate: string;
  certificate_expires_at: number | null;
  topic: string | null;
  pushes_accepted: number;
  pushes_failed: number;
  pushes_rejected: number;
}

export interface ListSourceStatus {
  id: string;
  fetched_at: number | null;
  problem: string | null;
  /** From when the server tries again. Null if the last attempt did not fail. */
  next_try_at: number | null;
}

export interface StatusLine {
  label: string;
  text: string;
  badge?: { tone: "ok" | "warn" | "bad"; word: string };
}

const CHECK_LABELS: Record<string, string> = {
  database: "Database",
  server_keys: "Server keys",
  deadman_sweep: "Watching for silent devices",
  alert_delivery: "Sending alerts",
};

const CHECK_BADGES: Record<string, StatusLine["badge"]> = {
  ok: { tone: "ok", word: "Working" },
  failing: { tone: "bad", word: "Not working" },
};

/** What is wrong and what to do about it, as in docs/self-hosting.md. The badge says that it does not work. */
const CHECK_FAILURES: Record<string, string> = {
  database: "The database does not answer. See whether the disk is full, then restart the server. The server's log says why.",
  server_keys:
    "The database belongs to other keys than the ones that the server loaded, or it does not say to which. Restore the last backup together with its key file.",
  deadman_sweep:
    "The last look failed or is overdue, so nobody may be told about a silent device. See whether the disk is full, then restart the server.",
  alert_delivery: "Alerts are not sent. Restart the server.",
};

const UNKNOWN = { tone: "warn", word: "Unknown" } as const;

/** Deleting stops as a whole if the server cannot read who has a hold. */
function deletionLine(state: CheckState): StatusLine {
  const texts: Partial<Record<CheckState, string>> = {
    ok: "",
    failing: "Something that has an end date was not deleted, for example because the holds could not be read. The server's log says why.",
  };
  return {
    label: "Deleting old records",
    text: texts[state] ?? "Not known since the server started",
    badge: CHECK_BADGES[state] ?? UNKNOWN,
  };
}

/** Without this list, a backup that is restored brings deleted records and accounts back. */
function deletionListLine(state: string): StatusLine {
  const label = "List of deleted records and accounts";
  const bad = (word: string, text: string): StatusLine => ({ label, text, badge: { tone: "bad", word } });
  const lines: Record<string, StatusLine> = {
    complete: { label, text: "Saved beside the database and with the backups", badge: { tone: "ok", word: "Saved" } },
    only_beside_database: {
      label,
      text: "Only beside the database. Start the server with --backup-dir to save it with the backups too.",
      badge: { tone: "warn", word: "One copy" },
    },
    not_in_backup_folder: {
      label,
      text: "It could not be read or saved in the directory given with --backup-dir. A backup that is restored without it can bring back a deleted record or account.",
      badge: { tone: "warn", word: "Not with the backups" },
    },
    not_saved: bad("Not saved", "It could not be saved beside the database. The server's log says why."),
    incomplete: bad(
      "Lost",
      "The file was missing when the server started. If the database is from a backup, deleted records and accounts may be back. Put the file back and restart the server.",
    ),
    not_repeated: bad("A record is back", "A deletion could not be repeated after a backup was restored. The server's log says why."),
    damaged: bad("Not readable", "The file beside the database cannot be read, so no record and no account is deleted. Put a good copy in its place and restart the server."),
  };
  return lines[state] ?? { label, text: "The server did not say whether this list is saved.", badge: UNKNOWN };
}

function sizeText(bytes: number): string {
  const megabytes = bytes / 1e6;
  if (megabytes < 1) return "less than 1 MB";
  return megabytes < 1000 ? `${Math.round(megabytes)} MB` : `${(megabytes / 1000).toFixed(1)} GB`;
}

function backupLine(backup: ServerStatus["last_backup"], format: TimeFormat): StatusLine {
  const label = "Last backup";
  if (backup.made_at !== undefined && (backup.state === "recent" || backup.state === "old")) {
    const text = localTime(backup.made_at, format);
    return backup.state === "recent" ? { label, text } : { label, text, badge: { tone: "warn", word: "Old" } };
  }
  const reasons: Record<string, string> = {
    not_set_up: "The server was not told where backups are kept. Start it with --backup-dir.",
    none_found: "There is no finished backup in the directory given with --backup-dir.",
  };
  return {
    label,
    text: reasons[backup.state] ?? "The backup directory could not be read. The server's log says why.",
    badge: UNKNOWN,
  };
}

const LIST_PROBLEMS: Record<string, string> = {
  not_allowed: "this server may not connect to its address",
  unreachable: "it did not answer",
  bad_answer: "it answered with something else",
  too_large: "it was far too large",
  failed_check: "it was not a working list",
  shrunk: "it lost more than half of its sites",
};

function nextTry(at: number | null, now: number, format: TimeFormat): string {
  if (at === null) return "When the server tries again is unknown.";
  return at <= now ? "The server tries again soon." : `The server tries again after ${localTime(at, format)}.`;
}

/** How old the oldest list is, and which ones could not be renewed. The last good ones stay in use. */
function listLine(status: ServerStatus, format: TimeFormat): StatusLine {
  const { list_sources: sources, list_made_at: madeAt } = status;
  const label = "Lists of sites";
  if (sources === null) {
    const kept = madeAt === null ? "" : ` The one from ${localTime(madeAt, format)} stays in use and gets old.`;
    return { label, text: `This server does not fetch them. It was started with --fetch-lists false. Start it without that to have it do so.${kept}` };
  }
  const missing = sources.filter((source) => source.fetched_at === null).map(({ id }) => id);
  const times = sources.flatMap(({ fetched_at }) => (fetched_at === null ? [] : [fetched_at]));
  const age = times.length > 0 ? `The oldest was fetched ${localTime(Math.min(...times), format)}.` : "None yet.";
  const problems = sources.flatMap(({ id, problem, next_try_at }) => {
    if (problem === null) return [];
    const reason = LIST_PROBLEMS[problem] ?? "the reason is unknown";
    return [`${id} was not renewed: ${reason}. ${nextTry(next_try_at, status.server_unix_ts, format)}`];
  });
  const lacking = times.length > 0 && missing.length > 0 ? [`Never fetched: ${missing.join(", ")}.`] : [];
  const facts = [age, ...lacking, ...problems];
  if (status.list_remake_failed) {
    const kept = madeAt === null ? "There is none yet." : `Devices keep the one from ${localTime(madeAt, format)}.`;
    const text = ["The list for devices could not be made again. The server's log says why.", kept, ...facts].join(" ");
    return { label, text, badge: { tone: "bad", word: "Not renewed" } };
  }
  const text = facts.join(" ");
  if (problems.length > 0 && times.length === 0) return { label, text, badge: { tone: "bad", word: "None fetched" } };
  if (problems.length > 0) return { label, text, badge: { tone: "warn", word: "Some are old" } };
  return missing.length > 0 ? { label, text, badge: UNKNOWN } : { label, text };
}

/** The push certificate, when it ends, and how the pushes since the start went. */
function applePushLine(push: ApplePushStatus | undefined, format: TimeFormat): StatusLine {
  const label = "Waking Apple devices";
  if (push === undefined) return { label, text: "The server did not say.", badge: UNKNOWN };
  if (!push.configured) {
    return {
      label,
      text: "There is no push certificate, so a managed Apple device gets a waiting command only when it checks in by itself. Start the server with --apns-cert and --apns-key.",
      badge: { tone: "warn", word: "Off" },
    };
  }
  const ends = push.certificate_expires_at === null ? "at an unknown time" : localTime(push.certificate_expires_at, format);
  const counts = `Since the start: ${push.pushes_accepted} taken by Apple, ${push.pushes_failed} failed and tried again, ${push.pushes_rejected} to devices that Apple no longer reaches.`;
  const lines: Record<string, StatusLine> = {
    valid: { label, text: `The push certificate ends ${ends}. ${counts}` },
    expires_soon: {
      label,
      text: `The push certificate ends ${ends}. Renew it with Apple before then, and restart the server with the new one. ${counts}`,
      badge: { tone: "warn", word: "Ends soon" },
    },
    expired: {
      label,
      text: `The push certificate ended ${ends}, so Apple refuses its pushes. Renew it with Apple and restart the server with the new one. ${counts}`,
      badge: { tone: "bad", word: "Expired" },
    },
  };
  return lines[push.certificate] ?? { label, text: `The state of the push certificate is unknown. ${counts}`, badge: UNKNOWN };
}

export function statusLines(status: ServerStatus, format: TimeFormat = {}): StatusLine[] {
  const { alerts } = status;
  const checks = Object.entries(status.checks).map(([check, state]) => ({
    label: CHECK_LABELS[check] ?? check,
    text: state === "failing" ? (CHECK_FAILURES[check] ?? "") : "",
    badge: CHECK_BADGES[state] ?? UNKNOWN,
  }));
  const lost = alerts.failed + alerts.dropped;
  return [
    ...checks,
    {
      label: "Last look for silent devices",
      text: status.last_sweep_at === null ? "None since the server started" : localTime(status.last_sweep_at, format),
    },
    deletionLine(status.deletions),
    deletionListLine(status.deletion_list),
    {
      label: "Alerts since the server started",
      text: `${alerts.delivered} delivered, ${lost} not delivered, ${alerts.waiting} waiting`,
      ...(lost > 0 ? { badge: { tone: "warn", word: "Some were lost" } as const } : {}),
    },
    backupLine(status.last_backup, format),
    listLine(status, format),
    applePushLine(status.apple_push, format),
    { label: "Size of the database", text: sizeText(status.database_bytes) },
    { label: "Running for", text: formatDuration(Math.max(0, status.server_unix_ts - status.started_at)) },
    { label: "Version", text: status.version },
  ];
}
