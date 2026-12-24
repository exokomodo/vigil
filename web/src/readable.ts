export interface TimeFormat {
  locale?: string;
  timeZone?: string;
}

export interface EventField {
  label: string;
  value: string;
  ts?: number;
}

const LAST_READABLE_TS = 253_402_300_799;

const EVENT_LABELS: Record<string, string> = {
  change_type: "Change",
  detected_wall_ts: "Device clock showed",
  elapsed_sec: "Silent for",
  first_ts: "First",
  gateway_grace_sec: "Allowed silence",
  heartbeat_grace_sec: "Allowed silence",
  incoming_seq: "Heartbeat number received",
  last_heartbeat_at: "Last heartbeat",
  last_heartbeat_seq: "Last heartbeat number",
  last_ts: "Last",
  reapplied: "Rules put back",
  reapply_error: "Error putting rules back",
  reported_metadata: "Reported details",
  reported_ts: "Reported time",
  server_down_sec: "Server not running for",
  silent_secs: "Silent for",
  trusted_now: "Trusted time",
  udid: "UDID",
};

export function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function codeHtml(text: string): string {
  return escapeHtml(text).replace(/`([^`]+)`/g, "<code>$1</code>");
}

function isReadableTs(ts: number): boolean {
  return Number.isSafeInteger(ts) && ts >= 0 && ts <= LAST_READABLE_TS;
}

export function isoTime(ts: number): string {
  return isReadableTs(ts) ? new Date(ts * 1000).toISOString().replace(".000Z", "Z") : String(ts);
}

export function localTime(ts: number | null, { locale, timeZone }: TimeFormat = {}): string {
  if (ts === null) return "never";
  if (!isReadableTs(ts)) return String(ts);
  return new Date(ts * 1000).toLocaleString(locale, {
    dateStyle: "medium",
    timeStyle: "medium",
    timeZone,
  });
}

export function localDay(ts: number, { locale, timeZone }: TimeFormat = {}): string {
  if (!isReadableTs(ts)) return String(ts);
  return new Date(ts * 1000).toLocaleDateString(locale, { dateStyle: "medium", timeZone });
}

export function timeTitle(ts: number): string {
  return `${isoTime(ts)} (UTC)`;
}

export function timeHtml(ts: number | null, format: TimeFormat = {}): string {
  const text = escapeHtml(localTime(ts, format));
  if (ts === null || !isReadableTs(ts)) return text;
  return `<time datetime="${isoTime(ts)}" title="${timeTitle(ts)}">${text}</time>`;
}

export function formatDuration(totalSecs: number): string {
  const units: [string, number][] = [
    ["d", Math.floor(totalSecs / 86400)],
    ["h", Math.floor(totalSecs / 3600) % 24],
    ["m", Math.floor(totalSecs / 60) % 60],
    ["s", Math.floor(totalSecs) % 60],
  ];
  const first = units.findIndex(([, count]) => count > 0);
  if (first < 0) return "0s";
  return units
    .slice(first, first + 2)
    .filter(([, count]) => count > 0)
    .map(([unit, count]) => `${count}${unit}`)
    .join(" ");
}

export function namedHtml(name: string | undefined, id: string): string {
  const idHtml = `<code>${escapeHtml(id)}</code>`;
  return name ? `<strong>${escapeHtml(name)}</strong> ${idHtml}` : idHtml;
}

function labelFor(key: string): string {
  if (Object.hasOwn(EVENT_LABELS, key)) return EVENT_LABELS[key];
  if (key === "") return "(no name)";
  if (!/^[a-z][a-z0-9]*(_[a-z0-9]+)*$/.test(key)) return key;
  const words = key.replaceAll("_", " ");
  return words[0].toUpperCase() + words.slice(1);
}

function scalarField(key: string, label: string, value: unknown): EventField {
  if (value === null) return { label, value: "no value" };
  if (value === "") return { label, value: "empty" };
  if (typeof value === "boolean") return { label, value: value ? "yes" : "no" };
  if (typeof value !== "number") return { label, value: String(value) };
  if (/(_at|_ts|^trusted_now)$/.test(key) && isReadableTs(value)) {
    return { label, value: localTime(value), ts: value };
  }
  if (/_secs?$/.test(key) && Number.isSafeInteger(value) && value >= 60) {
    return { label, value: `${formatDuration(value)} (${value} seconds)` };
  }
  if (/_secs?$/.test(key)) return { label, value: value === 1 ? "1 second" : `${value} seconds` };
  return { label, value: String(value) };
}

function fieldsOf(key: string, label: string, value: unknown): EventField[] {
  if (typeof value !== "object" || value === null) return [scalarField(key, label, value)];
  const entries = Object.entries(value);
  if (entries.length === 0) return [{ label, value: "empty" }];
  return entries.flatMap(([name, item]) =>
    Array.isArray(value)
      ? fieldsOf(key, `${label} ${Number(name) + 1}`, item)
      : fieldsOf(name, `${label}: ${labelFor(name)}`, item)
  );
}

export function eventFields(json: string): EventField[] {
  const asReceived = { label: "As received", value: json };
  let details: unknown;
  try {
    details = JSON.parse(json);
  } catch {
    return [asReceived];
  }
  const isRecord = typeof details === "object" && details !== null && !Array.isArray(details);
  const fields = isRecord
    ? Object.entries(details as object).flatMap(([key, value]) => fieldsOf(key, labelFor(key), value))
    : fieldsOf("", "Details", details);
  return JSON.stringify(details) === json ? fields : [...fields, asReceived];
}

export function eventFieldsHtml(json: string, format: TimeFormat = {}): string {
  const fields = eventFields(json);
  if (fields.length === 0) return `<span class="muted">No details</span>`;
  const rows = fields.map(({ label, value, ts }) => {
    const shown = ts === undefined ? escapeHtml(value) : timeHtml(ts, format);
    return `<div><dt>${escapeHtml(label)}</dt><dd>${shown}</dd></div>`;
  });
  return `<dl class="fields">${rows.join("")}</dl>`;
}
