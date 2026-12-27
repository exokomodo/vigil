// Words the server's status for whoever runs it. Everything here is about the server and nobody's record.

import { type TimeFormat, formatDuration, localTime } from "./readable.js";

type CheckState = "ok" | "failing" | "unknown";

export interface ServerStatus {
  version: string;
  server_unix_ts: number;
  started_at: number;
  checks: Record<string, CheckState>;
  last_sweep_at: number | null;
  database_bytes: number;
  alerts: { delivered: number; failed: number; dropped: number; waiting: number };
  // `made_at` is there only with the states "recent" and "old".
  last_backup: { state: string; made_at?: number };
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

const UNKNOWN = { tone: "warn", word: "Unknown" } as const;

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

export function statusLines(status: ServerStatus, format: TimeFormat = {}): StatusLine[] {
  const { alerts } = status;
  const checks = Object.entries(status.checks).map(([check, state]) => ({
    label: CHECK_LABELS[check] ?? check,
    text: "",
    badge: CHECK_BADGES[state] ?? UNKNOWN,
  }));
  const lost = alerts.failed + alerts.dropped;
  return [
    ...checks,
    {
      label: "Last look for silent devices",
      text: status.last_sweep_at === null ? "None since the server started" : localTime(status.last_sweep_at, format),
    },
    {
      label: "Alerts since the server started",
      text: `${alerts.delivered} delivered, ${lost} not delivered, ${alerts.waiting} waiting`,
      ...(lost > 0 ? { badge: { tone: "warn", word: "Some were lost" } as const } : {}),
    },
    backupLine(status.last_backup, format),
    { label: "Size of the database", text: sizeText(status.database_bytes) },
    { label: "Running for", text: formatDuration(Math.max(0, status.server_unix_ts - status.started_at)) },
    { label: "Version", text: status.version },
  ];
}
