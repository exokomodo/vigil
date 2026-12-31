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
  not_blocked: "Not blocked",
  incomplete: "List lacks well-known sites",
  not_covered: "Not covered",
  connections: "TCP connections",
  udp: "UDP flows",
  days: "Days",
  not_counted_secs: "Not counted for",
  reapplied: "Rules put back",
  reapply_error: "Error putting rules back",
  reported_metadata: "Reported details",
  reported_ts: "Reported time",
  server_down_sec: "Server not running for",
  silent_secs: "Silent for",
  trusted_now: "Trusted time",
  udid: "UDID",
};

/** What each reported problem with a browser means, and what can be done about it. */
const BROWSER_PROBLEMS: Record<string, [string, string]> = {
  settings_missing: [
    "Vigil's settings are not installed for it",
    "Install them as the hardening guide describes, or remove the browser.",
  ],
  settings_changed: [
    "Vigil's settings for it were changed",
    "Install them again as the hardening guide describes.",
  ],
  not_supported: [
    "Vigil cannot cover it. It has no settings that Vigil can use, or a VPN of its own that they do not turn off",
    "Remove it and use a browser that Vigil covers.",
  ],
  unverified_package: [
    "It is a Snap or Flatpak package, and nobody saw all of Vigil's settings and its extension work in it",
    "Install the package of your distribution or of the browser's maker instead.",
  ],
  version_too_old: [
    "It is too old to know all of Vigil's settings",
    "Update the browser, or install a newer version.",
  ],
  extension_missing: [
    "It ran without a connection from Vigil's extension",
    "Check that the extension is turned on and set up as the hardening guide describes.",
  ],
  unknown: ["The device could not check it", "Check that the settings files for it can be read and are valid JSON."],
};

const BROWSER_RESOLUTIONS: Record<string, string> = {
  settings_in_place: "Vigil's settings are in place",
  removed: "no longer installed",
  extension_connected: "Vigil's extension is connected",
};

const EXTENSION_STATES: Record<string, string> = {
  connected: "connected when it ran last",
  missing: "not connected",
  not_seen: "unknown, because it was not seen running for long enough",
  unknown: "unknown, because the device cannot see which programs run",
};

export interface BrowserCoverage {
  device_id: string;
  reported_at: number;
  not_covered: Record<string, string> | null;
  resolved?: Record<string, string>;
  extension?: Record<string, string> | null;
  // Missing or `null` if the device did not say whether they hide pictures.
  unknown_sites?: Record<string, string> | null;
}

export interface CategoryCoverage {
  device_id: string;
  reported_at: number;
  // `incomplete` is missing if the device did not check whether the list has the well-known sites.
  report: { policy_version: number; list: string; not_blocked: string[]; incomplete?: string[] } | null;
  // When the list that the policy names was uploaded, or the server fetched its oldest part. `null` if the server does not have it.
  list_uploaded_at: number | null;
}

/** Whether a device can block every site that nobody listed, and whether it uses the rules that say so. */
export interface UnlistedSitesStatus {
  device_id: string;
  // Whether the device is known to be able to.
  enforces: boolean;
  // `null` if the latest rules for it do not block unlisted sites.
  rules: {
    policy_version: number;
    mode: string;
    starts_at: number | null;
    // `null` if the last heartbeat did not say which rules are in use.
    in_use: boolean | null;
    // `null` if the server does not have the list of known sites.
    list_uploaded_at: number | null;
  } | null;
  // `null` if the latest rules hide no pictures. An older server does not say.
  hidden_pictures?: {
    policy_version: number;
    in_use: boolean | null;
    names_list: boolean;
    list_uploaded_at: number | null;
  } | null;
  rules_unreadable: boolean;
}

export interface LimitEnforcement {
  device_id: string;
  reported_at: number;
  report: { policy_version: number; limit_id?: string; problem?: string } | null;
}

/** How many connections of a device went to addresses that no allowed DNS answer named. */
export interface UnnamedConnectionsStatus {
  device_id: string;
  reported_at: number;
  // `null` if the device could not count, or the report could not be read.
  report: { connections: number; udp: number; days: number; not_counted_secs?: number } | null;
}

export interface AppBlockStatus {
  device_id: string;
  reported_at: number;
  // Both lists are missing if the phone could not find out.
  report: { policy_version: number; blocked?: string[]; not_blocked?: string[] } | null;
}

const APP_RULES: Record<string, string> = {
  gambling: "gambling apps on Vigil's list",
  named: "apps that the policy names",
};

// What a device sends in place of the ID of a limit, for the apps that the policy denies.
const DENIED_APPS_RULE = "apps.deny";

const LIMIT_PROBLEMS: Record<string, string> = {
  helper_missing: "The part of Vigil that enforces them is not installed or cannot be reached.",
  no_answer: "The part of Vigil that enforces them did not answer.",
  refused: "Vigil refused to close an app. Some programs are never closed, such as terminals and the desktop.",
  still_running: "An app went on running after its limit.",
  foreground_unknown: "The device cannot tell which app is in front.",
};

/** The same for a phone, where Android does the closing. */
const PHONE_LIMIT_PROBLEMS: Record<string, string> = {
  no_answer: "Android did not say whether an app is closed.",
  refused: "At least one app stays open, because the phone needs it or Vigil never blocks it.",
  still_running:
    "The phone cannot enforce all of a rule. It does not close other kinds of apps than gambling, and does not count websites. It still closes the apps that the rule names.",
  foreground_unknown: "The phone does not measure time in apps, so it cannot hold a daily limit. The apps that such a limit names are closed meanwhile.",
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
  INFO: ["Info", "badge-info"],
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
  BROWSER_NOT_COVERED: "Browser not covered or not checked",
  BROWSERS_COVERED: "Browsers covered, or fewer problems with them",
  CATEGORY_NOT_BLOCKED: "Denied category not blocked, or not completely",
  CATEGORIES_CHECKED: "Denied categories checked",
  APP_LIMIT_NOT_ENFORCED: "Strict app limit not enforced",
  APP_LIMITS_ENFORCED: "Strict app limits can be enforced",
  DENIED_APP_OPENED: "Denied app was open",
  DENIED_APP_NOT_CLOSED: "Denied app could not be closed",
  APPS_BLOCKED: "Blocked apps checked",
  APP_NOT_BLOCKED: "Blocked app can be opened, or not checked",
  USAGE_NOT_MEASURED: "Time in apps not measured",
  OTHER_PROFILE_FOUND: "Another user or profile on the phone, or not checked",
  UNNAMED_CONNECTIONS: "Connections to addresses without a site name, in a day",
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
  CLOSED_SETUP_REPORTED: "Heard from after its setup was closed",
  PROTECTION_TIER_LOWERED: "Protection can, or may, be removed more easily than before",
  EXIT_NOTICE_MISMATCH: "The device and the server do not agree about somebody leaving",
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

/** From when on a request to get in touch counts as late, in seconds. The alert goes by the same time. */
const LATE_REQUEST_SECS = 300;

/** When a check-in was made. One that a button on a device sent may have arrived much later than it was asked. */
export function checkInTimeHtml(arrivedAt: number, askedAt?: number, format: TimeFormat = {}): string {
  if (askedAt === undefined) return timeHtml(arrivedAt, format);
  const asked = `Asked on a device ${timeHtml(askedAt, format)}`;
  return arrivedAt - askedAt < LATE_REQUEST_SECS ? asked : `${asked}, arrived later, ${timeHtml(arrivedAt, format)}`;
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

export interface SetupClosure {
  closed_at: number;
  closed_by_name: string;
  // When something arrived from the device after all. Null while the entry is closed.
  reopened_at: number | null;
}

/** How somebody left alone, which is no release by the key holders. */
export interface LeftAlone {
  // Null if the server accepted no finished exit.
  way: string | null;
  // When the device said that an exit was finished, and the server did not accept that.
  refused_at: number | null;
}

export interface ExitDevice {
  deadman_state: string;
  left_alone?: LeftAlone | null;
}

/** Only a way that this page knows has its own words. Any other looks worse and not better. */
const WAYS_OUT: Record<string, [badge: string, tone: string, text: string]> = {
  after_the_wait: ["Left alone", "badge-warn", "Somebody left here alone, after the wait. The key holders did not release this device."],
  without_server: [
    "Left without the server",
    "badge-bad",
    "Somebody left here alone, after at least 30 days in which the device did not get the answers that it needed from this server. The key holders did not release this device, and the allies may not have been told in time.",
  ],
};
const WAY_UNKNOWN: [string, string, string] = [
  "Left alone, unknown how",
  "badge-bad",
  "Somebody left here alone. This page does not know how. The key holders did not release this device.",
];

function wayOut(way: string): [badge: string, tone: string, text: string] {
  return Object.hasOwn(WAYS_OUT, way) ? WAYS_OUT[way] : WAY_UNKNOWN;
}

export function hasLeftAlone(device: ExitDevice): boolean {
  return typeof device.left_alone?.way === "string";
}

/** That somebody left a device alone, or that the device said so and the server did not accept it. Otherwise empty. */
export function leftAloneHtml(device: ExitDevice, format: TimeFormat = {}): string {
  const left = device.left_alone;
  if (typeof left?.way === "string") {
    const [badge, tone, text] = wayOut(left.way);
    const isConfirmed = device.deadman_state === "unenrolled";
    const open = isConfirmed ? "" : " The device has not confirmed that its protection ended, so it still counts as enrolled.";
    return `<span class="badge ${tone}">${badge}</span><div class="muted">${text}${open}</div>`;
  }
  if (typeof left?.refused_at !== "number") return "";
  return `<span class="badge badge-bad">Leaving not accepted</span><div class="muted">On ${timeHtml(left.refused_at, format)} the device said that somebody finished leaving. What this server knows does not support that.</div>`;
}

export interface DeviceState extends ExitDevice {
  setup_unfinished: boolean;
  setup_closed: SetupClosure | null;
}

export function isSetupClosed(device: DeviceState): boolean {
  return device.setup_closed !== null && device.setup_closed.reopened_at === null && device.deadman_state !== "unenrolled";
}

/**
 * The state of a device. One that never sent anything is told apart from one that worked and went silent, but never
 * looks better for it. Any other state says more, so it stays. An entry that an ally closed says who and when, also
 * after it opened again.
 */
export function deviceStateHtml(device: DeviceState): string {
  const closure = device.setup_closed;
  if (closure === null) return openStateHtml(device);
  const closed = `closed by ${escapeHtml(closure.closed_by_name)} on ${timeHtml(closure.closed_at)}`;
  if (isSetupClosed(device)) {
    return `<span class="badge badge-warn" title="${escapeHtml(device.deadman_state)}">Setup did not finish</span><div class="muted">${closed}</div>`;
  }
  const reopened =
    closure.reopened_at === null
      ? ""
      : `, opened again on ${timeHtml(closure.reopened_at)}, because the device was heard from`;
  return `${openStateHtml(device)}<div class="muted">Setup did not finish, ${closed}${reopened}</div>`;
}

function openStateHtml(device: DeviceState): string {
  const state = device.deadman_state;
  const left = leftAloneHtml(device);
  if (state === "unenrolled" && hasLeftAlone(device)) return left;
  if (left !== "") return `${stateBadgeHtml(state)} ${left}`;
  return device.setup_unfinished && (state === "unknown" || state === "missing")
    ? `<span class="badge badge-bad" title="${state}">Setup did not finish</span>`
    : stateBadgeHtml(state);
}

export function severityBadgeHtml(severity: string): string {
  return badgeHtml(severity, SEVERITY_LABELS, "badge-bad");
}

export function moodBadgeHtml(mood: string): string {
  return badgeHtml(mood, MOOD_LABELS, "badge-info", false);
}

/** `metadata` tells somebody who left alone from a device that key holders released. */
export function eventKindHtml(kind: string, metadata?: unknown): string {
  if (kind === "CLEAN_UNENROLL" && typeof metadata === "object" && metadata !== null) {
    const { mechanism, way } = metadata as Record<string, unknown>;
    if (mechanism === "solo_exit") return namedHtml(wayOut(String(way))[0], kind);
  }
  const label = Object.hasOwn(EVENT_KIND_LABELS, kind) ? EVENT_KIND_LABELS[kind] : undefined;
  return namedHtml(label, kind);
}

// Devices write `allow_domain:` or `domain:`, and `readScope` in grant-text.ts accepts both.
export function scopeText(scope: string): string | undefined {
  if (Object.hasOwn(SCOPE_LABELS, scope)) return SCOPE_LABELS[scope];
  const [, kind, value] = /^(?:allow_)?(domain|app):(.+)$/su.exec(scope) ?? [];
  if (value === undefined) return undefined;
  if (kind === "app") return `Allow app ${value}`;
  return value.startsWith("*.")
    ? `Allow ${value.slice(2)} and everything under it`
    : `Allow ${value} (only this name)`;
}

export function scopeHtml(scope: string): string {
  return namedHtml(scopeText(scope), scope);
}

/** A label as it stands inside a sentence. "Wi-Fi" keeps its capital. */
export function inSentence(label: string): string {
  return label.replace(/^[A-Z](?=[a-z]+ )/, (first) => first.toLowerCase());
}

/** Who asks for what, on which device. The names are written by the person who asks, or by an ally. */
export function askedHtml(person: string | undefined, scope: string, seconds: number, device: string | undefined): string {
  const name = (text: string | undefined, unknown: string): string =>
    text ? `<strong><bdi>${escapeHtml(text)}</bdi></strong>` : unknown;
  const what = scopeText(scope);
  const asked = what === undefined ? `<code>${escapeHtml(scope)}</code>` : `<strong>${escapeHtml(inSentence(what))}</strong>`;
  return `${name(person, "Somebody unknown")} asks: ${asked}, for ${formatDuration(seconds)}, on ${name(device, "an unknown device")}`;
}

/** A scope in words only. One that has no words yet is shown as it is. */
export function scopeWordsHtml(scope: string): string {
  const text = scopeText(scope);
  return text === undefined ? `<code>${escapeHtml(scope)}</code>` : `<strong>${escapeHtml(text)}</strong>`;
}

/**
 * Names devices without their full codes. A device gets a short form of its code when it has no name, is
 * not in the list, or shares its name with another one.
 */
export function deviceLabels(devices: { id: string; name: string }[]): (id: string) => string {
  const names = new Map(devices.map((device) => [device.id, device.name.trim()]));
  const uses = new Map<string, number>();
  for (const name of names.values()) uses.set(name, (uses.get(name) ?? 0) + 1);
  return (id) => {
    const name = names.get(id);
    const short = id.replace(/^dev_/, "").slice(0, 8);
    if (!name) return `Device ${short}`;
    return uses.get(name) === 1 ? name : `${name} (${short})`;
  };
}

/** Keeps codes within reach of someone who asks for help, without showing them to everyone else. */
export function supportCodesHtml(codes: string[]): string {
  const shown = codes.map((code) => `<code>${escapeHtml(code)}</code>`).join("<br/>");
  return `<details class="support-codes"><summary>${codes.length === 1 ? "Code" : "Codes"} for support</summary>${shown}</details>`;
}

/** The extension in each browser that it can be set up in. Its connection is a sign and no proof. */
function extensionHtml(states: Record<string, string> | null | undefined): string {
  if (!states) return `<div class="muted">Vigil's browser extension: this device does not look for it</div>`;
  const items = Object.entries(states).map(([name, raw]) => {
    const text = Object.hasOwn(EXTENSION_STATES, raw) ? EXTENSION_STATES[raw] : raw;
    return `${escapeHtml(name)} ${escapeHtml(text)}`;
  });
  return items.length === 0 ? "" : `<div>Vigil's browser extension: ${items.join("; ")}</div>`;
}

/** What a device last reported about its browsers. `howToFix` adds what can be done about each. */
export function browserCoverageHtml(
  coverage: BrowserCoverage | undefined,
  howToFix = false,
  format: TimeFormat = {}
): string {
  if (!coverage) return `<div class="muted">Browsers: not reported by this device</div>`;
  const when = `<span class="muted">reported ${timeHtml(coverage.reported_at, format)}</span>`;
  if (!coverage.not_covered) {
    return `<div>Browsers: unknown, because the report could not be read, ${when}</div>`;
  }
  const problems = Object.entries(coverage.not_covered);
  const resolved = Object.entries(coverage.resolved ?? {})
    .map(([name, raw]) => {
      if (raw === "extension_not_checked") {
        return `<div>Unknown now: whether ${escapeHtml(name)} has Vigil's extension. It was not connected before.</div>`;
      }
      const text = Object.hasOwn(BROWSER_RESOLUTIONS, raw) ? BROWSER_RESOLUTIONS[raw] : raw;
      return `<div class="muted">No longer a problem: ${escapeHtml(name)}, ${escapeHtml(text)}</div>`;
    })
    .join("");
  const extension = extensionHtml(coverage.extension);
  if (problems.length === 0) return `<div>Browsers: no problem found, ${when}${resolved}${extension}</div>`;
  const items = problems.map(([name, raw]) => {
    const [problem, fix] = Object.hasOwn(BROWSER_PROBLEMS, raw) ? BROWSER_PROBLEMS[raw] : [raw, ""];
    const advice = howToFix && fix ? ` ${escapeHtml(fix)}` : "";
    return `<li><strong>${escapeHtml(name)}:</strong> ${escapeHtml(problem)}.${advice}</li>`;
  });
  return `<div>Browsers not covered or not checked, ${when}<ul>${items.join("")}</ul>${resolved}${extension}</div>`;
}

const OLD_LIST_SECS = 60 * 86_400;

function listAgeHtml(uploadedAt: number | null, nowSecs: number, format: TimeFormat): string {
  if (uploadedAt === null) {
    return "<div>It is unknown how old the list is, because this server does not have it.</div>";
  }
  const uploaded = `<div>The list was uploaded or fetched ${timeHtml(uploadedAt, format)}, and may have been made earlier`;
  return nowSecs - uploadedAt < OLD_LIST_SECS
    ? `${uploaded}.</div>`
    : `${uploaded}. <span class="badge badge-warn">Old list</span> It lacks sites that are newer. The ally can make and publish a new one.</div>`;
}

/** Whether the categories that the policy denies are really blocked, as the device last reported it. */
export function categoryCoverageHtml(
  coverage: CategoryCoverage | undefined,
  activePolicyVersion: number,
  format: TimeFormat = {},
  nowSecs = Date.now() / 1000
): string {
  if (!coverage) {
    return `<div class="muted">Denied categories: not reported by this device, so it is unknown whether they are blocked</div>`;
  }
  const { report } = coverage;
  const when = `<span class="muted">reported ${timeHtml(coverage.reported_at, format)}</span>`;
  if (!report) {
    return `<div>Denied categories: unknown, because the report could not be read, ${when}</div>`;
  }
  if (report.policy_version !== activePolicyVersion) {
    return `<div>Denied categories: unknown for the policy in force, because the last report was about version ${report.policy_version}, ${when}</div>`;
  }
  const age = report.list === "in_use" ? listAgeHtml(coverage.list_uploaded_at, nowSecs, format) : "";
  const strong = (names: string[]) => names.map((name) => `<strong>${escapeHtml(name)}</strong>`).join(", ");
  const lacking =
    report.incomplete && report.incomplete.length > 0
      ? `<div><span class="badge badge-warn">List incomplete</span> It lacks well-known sites for ${strong(report.incomplete)}. The device blocks only what is on the list. The ally can publish a complete one.</div>`
      : "";
  if (report.not_blocked.length > 0) {
    const names = strong(report.not_blocked);
    const advice =
      report.list === "not_named"
        ? "The policy names no list of sites for its categories. The ally has to make a list, name it in the policy and sign that."
        : report.list === "in_use"
          ? "The list of sites on this device has none for them. The ally has to add some to the list, or take the category out of the policy."
          : "";
    return `<div>Denied categories <span class="badge badge-warn">Not blocked</span> ${names}, ${when}<div>${advice} The hardening guide says how.</div>${lacking}${age}</div>`;
  }
  if (report.list === "in_use") {
    const unchecked = report.incomplete ? "" : "<div>This device did not check whether the list has the well-known sites.</div>";
    return `<div>Denied categories: all have sites in the list, ${when}${lacking}${unchecked}${age}</div>`;
  }
  if (report.list === "not_named") return `<div>Denied categories: the policy denies none, ${when}</div>`;
  if (report.list === "unusable") {
    return `<div>Denied categories: unknown, because the device cannot use the list that the policy names. Until it can, it blocks every site that no other rule allows, except places to get help, ${when}</div>`;
  }
  return `<div>Denied categories: unknown, ${when}</div>`;
}

export const UNLISTED_MODES: Record<string, string> = {
  known_sites: "Only known sites and those that the ally approved open",
  approved_only: "Only sites that the ally approved open",
};

/** Whether sites that nobody listed are blocked on the device. Whatever is not known is said to be unknown. */
export function unlistedSitesHtml(
  status: UnlistedSitesStatus | undefined,
  device: { deadman_state: string },
  format: TimeFormat = {},
  nowSecs = Date.now() / 1000
): string {
  const line = (badge: string, word: string, text: string): string =>
    `<div>Unlisted sites <span class="badge ${badge}">${word}</span> ${text}</div>`;
  if (!status) return line("badge-warn", "Unknown", "The server did not say whether they are blocked.");
  const { enforces, rules } = status;
  if (status.rules_unreadable) return line("badge-warn", "Unknown", "The server could not read the rules.");
  if (!rules) {
    const able = enforces ? "This device could block them." : "It is not known that this device could block them.";
    return `<div class="muted">Unlisted sites: open, because the rules do not block them. ${able}</div>`;
  }
  const mode = Object.hasOwn(UNLISTED_MODES, rules.mode) ? UNLISTED_MODES[rules.mode] : `Mode: ${rules.mode}`;
  const age = listAgeHtml(rules.list_uploaded_at, nowSecs, format);
  const say = (badge: string, word: string, text: string): string =>
    line(badge, word, `${text} ${escapeHtml(mode)} with version ${rules.policy_version} of the rules.${age}`);
  if (rules.in_use === false) {
    return say("badge-warn", "Older rules", "This device still uses other rules than the latest ones.");
  }
  if (rules.in_use === null) return say("badge-warn", "Unknown", "The device has not said which rules it uses.");
  if (device.deadman_state === "missing") {
    return say("badge-warn", "Unknown", "The device is silent. Before that it used the latest rules.");
  }
  if (rules.starts_at !== null && rules.starts_at > nowSecs) {
    return say("badge-info", "Learning", `They open until ${timeHtml(rules.starts_at, format)}, when blocking starts.`);
  }
  return say("badge-ok", "Blocked", "The device uses the latest rules.");
}

const PICTURE_RULES: Record<string, string> = {
  followed: "said when it ran last that it hides them",
  not_followed: "does not hide them. Update Vigil's extension in it",
};

/**
 * Whether the browsers of the device hide pictures on sites that are neither known nor approved. Empty if the rules do
 * not say so. A browser that was not seen to follow the rule is unknown.
 */
export function hiddenPicturesHtml(
  status: UnlistedSitesStatus | undefined,
  coverage: BrowserCoverage | undefined,
  device: { deadman_state: string },
  format: TimeFormat = {},
  nowSecs = Date.now() / 1000
): string {
  const rules = status?.hidden_pictures;
  if (!rules) return "";
  const list = rules.names_list
    ? listAgeHtml(rules.list_uploaded_at, nowSecs, format)
    : "<div>The rules name no list of known sites, so pictures stay only on sites that the ally approved and on places to get help.</div>";
  const say = (badge: string, word: string, text: string): string =>
    `<div>Pictures on unknown sites <span class="badge ${badge}">${word}</span> ${text} Version ${rules.policy_version} of the rules hides them.${list}</div>`;
  if (rules.in_use === false) {
    return say("badge-warn", "Older rules", "This device still uses other rules than the latest ones.");
  }
  if (rules.in_use === null) return say("badge-warn", "Unknown", "The device has not said which rules it uses.");
  if (device.deadman_state === "missing") return say("badge-warn", "Unknown", "The device is silent.");
  if (!coverage?.unknown_sites) {
    return say(
      "badge-warn",
      "Unknown",
      "The device has not said whether its browsers do so. Only Vigil's extension can, in a browser that is connected to the Linux daemon."
    );
  }
  const { unknown_sites: pictures } = coverage;
  // Vigil's extension cannot be in every browser that is not covered.
  const names = [...new Set([...Object.keys(pictures), ...Object.keys(coverage.not_covered ?? {})])].sort();
  const stateOf = (name: string): string => (Object.hasOwn(pictures, name) ? pictures[name] : "unknown");
  const items = names.map((name) => {
    const state = stateOf(name);
    const text = Object.hasOwn(PICTURE_RULES, state) ? PICTURE_RULES[state] : "unknown whether it hides them";
    return `<li><strong>${escapeHtml(name)}:</strong> ${text}.</li>`;
  });
  const browsers = `<ul>${items.join("")}</ul>`;
  if (names.some((name) => stateOf(name) === "not_followed")) return say("badge-warn", "Not in every browser", browsers);
  const allSaidSo = names.length > 0 && names.every((name) => stateOf(name) === "followed");
  return allSaidSo ? say("badge-ok", "Hidden", browsers) : say("badge-warn", "Unknown", browsers);
}

/**
 * Whether the device enforces the strict app limits and curfews of its policy, as it last reported it. Whatever is
 * missing, old or not understood is unknown, and never enforced.
 */
export function limitEnforcementHtml(
  limits: LimitEnforcement | undefined,
  device: { active_policy_version: number; deadman_state: string; platform?: string },
  format: TimeFormat = {}
): string {
  const line = (badge: string, word: string, text: string): string =>
    `<div>App limits <span class="badge ${badge}">${word}</span> ${text}</div>`;
  const unknown = (text: string): string => line("badge-warn", "Unknown", text);
  if (!limits) return unknown("This device has not reported whether it enforces them.");

  const { report } = limits;
  const when = `<span class="muted">Reported ${timeHtml(limits.reported_at, format)}.</span>`;
  if (!report) return unknown(`The report could not be read. ${when}`);
  if (report.policy_version !== device.active_policy_version) {
    return unknown(`The last report was about version ${report.policy_version} of the policy. ${when}`);
  }
  if (report.problem !== undefined) {
    const isPhone = device.platform === "android";
    const problems = isPhone ? { ...LIMIT_PROBLEMS, ...PHONE_LIMIT_PROBLEMS } : LIMIT_PROBLEMS;
    const known = Object.hasOwn(problems, report.problem);
    const reason = known ? problems[report.problem] : `Reason: ${report.problem}.`;
    const id = report.limit_id;
    const named = id === DENIED_APPS_RULE ? " Rule: the list of denied apps." : ` Limit: <strong>${escapeHtml(id ?? "")}</strong>.`;
    const limit = id === undefined ? "" : named;
    return line("badge-warn", isPhone ? "Not fully enforced" : "Only measured", `${escapeHtml(reason)}${limit} ${when}`);
  }
  if (device.deadman_state === "missing") {
    return unknown(`The device is silent. Before that it reported that it enforces them. ${when}`);
  }
  return line("badge-ok", "Enforced", `The device reported that it can enforce strict limits. ${when}`);
}

/**
 * How many connections went to addresses that no allowed DNS answer named, as a device last reported it. A number alone is no
 * finding, so it never looks like one. Whatever is missing is unknown, and never none.
 */
export function unnamedConnectionsHtml(
  status: UnnamedConnectionsStatus | undefined,
  device: { deadman_state: string },
  format: TimeFormat = {}
): string {
  const line = (badge: string, word: string, text: string): string =>
    `<div>Connections to addresses without a site name <span class="badge ${badge}">${word}</span> ${text}</div>`;
  const unknown = (text: string): string => line("badge-warn", "Unknown", text);
  if (!status) return unknown("This device has not reported how many there were. It does so once a day if its version of Vigil can count them.");

  const { report } = status;
  const when = `<span class="muted">Reported ${timeHtml(status.reported_at, format)}.</span>`;
  if (!report) return unknown(`The device could not count them. ${when}`);
  if (device.deadman_state === "missing") {
    return unknown(`The device is silent, so its last report says nothing about now. ${when}`);
  }
  const total = report.connections + report.udp;
  const missed = report.not_counted_secs;
  const days = report.days === 1 ? "a day" : `${report.days} days`;
  const gap = missed === undefined ? "" : ` For ${formatDuration(missed)} of that, nobody counted, so there may have been more.`;
  const meaning =
    total === 0
      ? ""
      : " No lookup that Vigil let through gave these addresses. Calls, games and file sharing do this too, so compare the number with other days before you ask about it.";
  return line(
    "badge-info",
    `${missed === undefined ? "" : "At least "}${total}`,
    `In ${days}: ${report.connections} over TCP and ${report.udp} over UDP.${gap}${meaning} ${when}`
  );
}

/**
 * Whether a phone blocks the apps that its policy blocks, as it last reported it. Whatever is missing, old or not
 * understood is unknown, and never blocked. This says nothing about websites.
 */
export function appBlocksHtml(
  blocks: AppBlockStatus | undefined,
  device: { active_policy_version: number; deadman_state: string },
  format: TimeFormat = {}
): string {
  const line = (badge: string, word: string, text: string): string =>
    `<div>Blocked apps <span class="badge ${badge}">${word}</span> ${text}</div>`;
  const unknown = (text: string): string => line("badge-warn", "Unknown", text);
  const names = (rules: string[]): string =>
    rules.map((rule) => escapeHtml(Object.hasOwn(APP_RULES, rule) ? APP_RULES[rule] : rule)).join(" and ");
  if (!blocks) {
    return unknown(
      "This phone has not reported whether it blocks apps. It reports that only if the policy blocks some, by name or with a curfew, blocked hours or a daily limit. A list of websites does not block apps."
    );
  }

  const { report } = blocks;
  const when = `<span class="muted">Reported ${timeHtml(blocks.reported_at, format)}.</span>`;
  if (!report) return unknown(`The report could not be read. ${when}`);
  if (report.policy_version !== device.active_policy_version) {
    return unknown(
      `The last report was about version ${report.policy_version} of the policy. A phone reports only if the policy blocks apps by name, or with a curfew, blocked hours or a limit on use. ${when}`
    );
  }
  if (device.deadman_state === "missing") {
    return unknown(`The phone is silent, so its last report may no longer be true. ${when}`);
  }
  const { blocked, not_blocked: open } = report;
  if (!blocked || !open) return unknown(`The phone could not find out, or did not know what time it is. ${when}`);
  if (open.length > 0) {
    const others = blocked.length > 0 ? ` Blocked: ${names(blocked)}.` : "";
    return line(
      "badge-bad",
      "Not blocked",
      `At least one installed app can still be opened: ${names(open)}. Vigil never blocks an app that the phone needs, or one for passwords, banking or health.${others} ${when}`
    );
  }
  const limit =
    "An app that is neither on Vigil's list nor named in the policy is not covered.";
  if (blocked.length === 0) {
    return line(
      "badge-info",
      "None now",
      `When the phone looked, there was no app to block: none is installed, a grant opens it, it is outside its blocked hours, or no limit on its use is reached. ${limit} ${when}`
    );
  }
  return line("badge-ok", "Blocked", `Installed and blocked: ${names(blocked)}. ${limit} ${when}`);
}

/** The details of an event, or `undefined` if they cannot be read. */
export function parsedDetails(json: string): unknown {
  try {
    return JSON.parse(json);
  } catch {
    return undefined;
  }
}

/** When a device accepted a release that it reported late, by its own clock, and when the server heard of it. Empty for any other event. */
export function lateReleaseHtml(
  event: { kind: string; event_ts: number; received_at: number; metadata_json: string },
  format: TimeFormat = {}
): string {
  if (event.kind !== "CLEAN_UNENROLL") return "";
  const details = parsedDetails(event.metadata_json);
  const isLate =
    typeof details === "object" && details !== null && "reported_late" in details && details.reported_late === true;
  if (!isLate) return "";
  return `<div>The device says that it accepted the release on ${timeHtml(event.event_ts, format)}. The server heard of it on ${timeHtml(event.received_at, format)}.</div>`;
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
