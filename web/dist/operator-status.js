// Words the server's status for whoever runs it. Everything here is about the server and nobody's record.
import { formatDuration, localTime } from "./readable.js";
const CHECK_LABELS = {
    database: "Database",
    server_keys: "Server keys",
    deadman_sweep: "Watching for silent devices",
    alert_delivery: "Sending alerts",
};
const CHECK_BADGES = {
    ok: { tone: "ok", word: "Working" },
    failing: { tone: "bad", word: "Not working" },
};
const UNKNOWN = { tone: "warn", word: "Unknown" };
function sizeText(bytes) {
    const megabytes = bytes / 1e6;
    if (megabytes < 1)
        return "less than 1 MB";
    return megabytes < 1000 ? `${Math.round(megabytes)} MB` : `${(megabytes / 1000).toFixed(1)} GB`;
}
function backupLine(backup, format) {
    const label = "Last backup";
    if (backup.made_at !== undefined && (backup.state === "recent" || backup.state === "old")) {
        const text = localTime(backup.made_at, format);
        return backup.state === "recent" ? { label, text } : { label, text, badge: { tone: "warn", word: "Old" } };
    }
    const reasons = {
        not_set_up: "The server was not told where backups are kept. Start it with --backup-dir.",
        none_found: "There is no finished backup in the directory given with --backup-dir.",
    };
    return {
        label,
        text: reasons[backup.state] ?? "The backup directory could not be read. The server's log says why.",
        badge: UNKNOWN,
    };
}
export function statusLines(status, format = {}) {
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
            ...(lost > 0 ? { badge: { tone: "warn", word: "Some were lost" } } : {}),
        },
        backupLine(status.last_backup, format),
        { label: "Size of the database", text: sizeText(status.database_bytes) },
        { label: "Running for", text: formatDuration(Math.max(0, status.server_unix_ts - status.started_at)) },
        { label: "Version", text: status.version },
    ];
}
