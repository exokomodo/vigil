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

const ACTING_ROLES = new Set(["primary", "backup", "quorum_cosigner"]);

const ROLE_LABELS: Record<string, [string, string]> = {
  primary: ["Primary ally", "badge-ok"],
  backup: ["Backup ally", "badge-info"],
  quorum_cosigner: ["Release co-signer", "badge-info"],
  viewer: ["Read-only viewer", "badge-warn"],
};

const TIER_LABELS: Record<string, [string, string]> = {
  TIER_2_HARDENED: ["Hardened", "badge-ok"],
  TIER_1_STANDARD: ["Standard", "badge-warn"],
  TIER_0_NETWORK_ONLY: ["DNS only", "badge-bad"],
};

const STATE_LABELS: Record<string, [string, string]> = {
  healthy: ["Healthy", "badge-ok"],
  travel: ["Travel window", "badge-warn"],
  degraded: ["Degraded", "badge-warn"],
  unknown: ["Unknown", "badge-warn"],
  missing: ["Missing", "badge-bad"],
  tamper_suspected: ["Tamper suspected", "badge-bad"],
  unenrolled: ["Released", "badge-info"],
};

const SEVERITY_LABELS: Record<string, [string, string]> = {
  INFO: ["Info", "badge-ok"],
  WARN: ["Warning", "badge-warn"],
  HIGH_TAMPER: ["High tamper", "badge-bad"],
  CRITICAL_DEADMAN: ["Device silent", "badge-bad"],
};

const MOOD_LABELS: Record<string, [string, string]> = {
  strong: ["Strong", "badge-ok"],
  tempted: ["Tempted", "badge-warn"],
  struggled: ["Struggled", "badge-bad"],
  note: ["Note", "badge-info"],
};

const EVENT_KIND_LABELS: Record<string, string> = {
  UNINSTALL_ATTEMPT: "Uninstall or release refused",
  MDM_PROFILE_REMOVED: "MDM profile removed",
  VPN_LOCKDOWN_REVOKED: "VPN lockdown turned off",
  ACCESSIBILITY_REVOKED: "Accessibility guard turned off",
  FIREWALL_RULE_TAMPER: "Firewall rules changed",
  DAEMON_KILLED_RESTARTED: "Daemon stopped and restarted",
  SAFE_MODE_BOOT: "Safe-mode boot",
  CLOCK_TAMPER: "Device clock changed",
  POLICY_ROLLBACK_ATTEMPT: "Older policy rejected",
  BYPASS_DOH_ATTEMPT: "Encrypted DNS bypass blocked",
  BYPASS_VPN_ATTEMPT: "Unapproved VPN or Tor blocked",
  BYPASS_QUIC_ATTEMPT: "QUIC bypass blocked",
  BYPASS_DNS_ATTEMPT: "Direct DNS bypass blocked",
  UNAUTHORIZED_BROWSER_LAUNCHED: "Unapproved browser opened",
  OFFLINE_UNLOCK_USED: "Offline break-glass code used",
  CLEAN_UNENROLL: "Authorized device release",
  CRITICAL_DEADMAN: "No heartbeat within grace window",
  GATEWAY_WITNESS_MISSING: "Silent on DNS gateway",
  LOCAL_AI_FLAGGED: "On-device content finding",
  JOURNAL_CHAIN_BROKEN: "Offline journal did not verify",
};

const SCOPE_LABELS: Record<string, string> = {
  pause_filtering: "Pause filtering",
  pause_all: "Pause filtering",
  captive_portal_bypass: "Wi-Fi sign-in pause",
  travel_window: "Travel window",
  unenroll: "Release device",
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

function badgeHtml(
  raw: string,
  table: Record<string, [string, string]>,
  fallbackClass: string,
  withTitle = true
): string {
  const entry = Object.hasOwn(table, raw) ? table[raw] : undefined;
  if (!entry) {
    return `<span class="badge ${fallbackClass}">${escapeHtml(raw)}</span>`;
  }
  const [label, tone] = entry;
  const title = withTitle ? ` title="${escapeHtml(raw)}"` : "";
  return `<span class="badge ${tone}"${title}>${escapeHtml(label)}</span>`;
}

export function canModeratorAct(role: string | undefined): boolean {
  return role !== undefined && ACTING_ROLES.has(role);
}

export function roleLabel(role: string): string {
  return Object.hasOwn(ROLE_LABELS, role) ? ROLE_LABELS[role][0] : role;
}

export function roleBadgeHtml(role: string): string {
  return badgeHtml(role, ROLE_LABELS, "badge-warn");
}

export function tierBadgeHtml(tier: string): string {
  return badgeHtml(tier, TIER_LABELS, "badge-bad");
}

export function stateBadgeHtml(state: string): string {
  return badgeHtml(state, STATE_LABELS, "badge-bad");
}

export function severityBadgeHtml(severity: string): string {
  return badgeHtml(severity, SEVERITY_LABELS, "badge-bad");
}

export function moodBadgeHtml(mood: string): string {
  return badgeHtml(mood, MOOD_LABELS, "badge-info", false);
}

export function eventKindHtml(kind: string): string {
  const label = Object.hasOwn(EVENT_KIND_LABELS, kind) ? EVENT_KIND_LABELS[kind] : undefined;
  return namedHtml(label, kind);
}

export function scopeHtml(scope: string): string {
  if (Object.hasOwn(SCOPE_LABELS, scope)) {
    return namedHtml(SCOPE_LABELS[scope], scope);
  }
  if (scope.startsWith("domain:") && scope.length > "domain:".length) {
    return namedHtml(`Allow ${scope.slice("domain:".length)}`, scope);
  }
  if (scope.startsWith("app:") && scope.length > "app:".length) {
    return namedHtml(`Allow app ${scope.slice("app:".length)}`, scope);
  }
  return namedHtml(undefined, scope);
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
