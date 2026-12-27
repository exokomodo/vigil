// Copyright 2026 ExoKomodo — Dedicated under MIT-0 (MIT No Attribution).
//
// Adds up the time that the active tab of a focused window had the user's attention, per registrable domain
// and local hour, in the record shape of `crates/vigil-core/src/usage.rs`. Never keeps a title, a path, a
// query or a full address. Banking, health and password manager sites, and
// places to get help, are kept by category only.

/** The app named in every record. The extension cannot tell which browser it runs in. */
export const BROWSER_APP_ID = "web-browser";

/** A gap between two checkpoints longer than this was not watched, and counts for nothing. */
export const MAX_UNWATCHED_MS = 3 * 60_000;

const BUCKET_MS = 3_600_000;

/** `MAX_USAGE_AGE_DAYS` in vigil-core. Older buckets would be refused. */
const MAX_AGE_MS = 31 * 86_400_000;

export type UsageCategory = "browsers" | "finance" | "health" | "productivity";

export interface UsageAttributes {
  "vigil.app.id": string;
  "vigil.app.category": UsageCategory;
  "url.registered_domain"?: string;
}

/** `UsageRecord` in vigil-core. */
export interface UsageRecord {
  start_unix_ts: number;
  utc_offset_min: number;
  foreground_seconds: number;
  attributes: UsageAttributes;
}

/** `UsageReport` in vigil-core. The extension knows of no limits, so it has no events. */
export interface UsageReport {
  records: UsageRecord[];
  events: never[];
}

interface StoredRecord {
  start_ms: number;
  utc_offset_min: number;
  foreground_ms: number;
  attributes: UsageAttributes;
}

export interface UsageState {
  /** What has the user's attention, and since the last checkpoint. */
  active: { attributes: UsageAttributes; since: number } | null;
  records: StoredRecord[];
}

// Domain labels and site names, not words.
// cspell:disable
// `SHARED_SECOND_LEVELS` and `PRIVATE_TOP_LEVELS` in crates/vigil-core/src/content.rs.
export const SHARED_SECOND_LEVELS = new Set([
  "ac", "co", "com", "edu", "go", "gob", "gouv", "gov", "ltd", "me", "mil", "ne", "net", "nom", "or", "org",
  "plc", "sch",
]);
export const PRIVATE_TOP_LEVELS = new Set(["arpa", "home", "internal", "lan", "local", "localhost"]);

/** Sites whose name alone says too much. They are reported by category only. */
const SENSITIVE_DOMAINS: Readonly<Record<string, UsageCategory>> = {
  "americanexpress.com": "finance",
  "bankofamerica.com": "finance",
  "capitalone.com": "finance",
  "chase.com": "finance",
  "citi.com": "finance",
  "fidelity.com": "finance",
  "paypal.com": "finance",
  "schwab.com": "finance",
  "vanguard.com": "finance",
  "venmo.com": "finance",
  "wellsfargo.com": "finance",
  "goodrx.com": "health",
  "healthline.com": "health",
  "mayoclinic.org": "health",
  "teladoc.com": "health",
  "webmd.com": "health",
  // A password manager has no category of its own. Its name is withheld all the same.
  "1password.com": "productivity",
  "bitwarden.com": "productivity",
  "dashlane.com": "productivity",
  "keepersecurity.com": "productivity",
  "lastpass.com": "productivity",
};

/** `help_sites` in data/list-sources.toml: crisis lines, recovery groups, health and sex education. */
export const HELP_SITES: ReadonlySet<string> = new Set([
  "1800gambler.net",
  "988lifeline.org",
  "aa.org",
  "afsp.org",
  "al-anon.org",
  "amaze.org",
  "anad.org",
  "beateatingdisorders.org.uk",
  "bedsider.org",
  "betblocker.org",
  "brook.org.uk",
  "butterfly.org.au",
  "celebraterecovery.com",
  "childline.org.uk",
  "covenanteyes.com",
  "crisistextline.org",
  "debtorsanonymous.org",
  "fightthenewdrug.org",
  "findahelpline.com",
  "gamban.com",
  "gambleaware.org",
  "gamblersanonymous.org",
  "gamblingtherapy.org",
  "gamcare.org.uk",
  "gamstop.co.uk",
  "giveusashout.org",
  "harmreduction.org",
  "itgetsbetter.org",
  "kidshealth.org",
  "loveisrespect.org",
  "marijuana-anonymous.org",
  "missingkids.org",
  "na.org",
  "nami.org",
  "nationaleatingdisorders.org",
  "ncpgambling.org",
  "nhs.uk",
  "nofap.com",
  "ourbodiesourselves.org",
  "plannedparenthood.org",
  "pornaddictsanonymous.org",
  "puredesire.org",
  "rainn.org",
  "release.org.uk",
  "s-anon.org",
  "sa.org",
  "saa-recovery.org",
  "samaritans.org",
  "samhsa.gov",
  "scarleteen.com",
  "sexetc.org",
  "slaafws.org",
  "smartrecovery.org",
  "stepchange.org",
  "stopitnow.org",
  "talktofrank.com",
  "thehotline.org",
  "thetrevorproject.org",
  "xxxchurch.com",
  "yourbrainonporn.com",
]);
// cspell:enable

/** Whether `host` is a place to get help, or below one. */
export function isHelpSite(host: string): boolean {
  const labels = host.toLowerCase().replace(/\.$/, "").split(".");
  return labels.some((_, at) => HELP_SITES.has(labels.slice(at).join(".")));
}

/** `RegistrableDomain::from_host` in vigil-core: the last two labels, or null where they could name too much. */
export function registrableDomain(host: string): string | null {
  const name = (host.endsWith(".") ? host.slice(0, -1) : host).toLowerCase();
  const labels = name.split(".");
  if (name.length > 253 || labels.length < 2 || !labels.every((label) => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(label))) {
    return null;
  }
  const [second, top] = labels.slice(-2) as [string, string];
  const isTopLevel = top.length >= 2 && (/^[a-z]+$/.test(top) || top.startsWith("xn--")) && !PRIVATE_TOP_LEVELS.has(top);
  const isSharedSuffix = top.length === 2 && SHARED_SECOND_LEVELS.has(second);
  return isTopLevel && !isSharedSuffix ? `${second}.${top}` : null;
}

/** What time on `url` is credited to: its registrable domain, or only its category when that is sensitive. */
export function subjectOf(url: string): UsageAttributes {
  const browser: UsageAttributes = { "vigil.app.id": BROWSER_APP_ID, "vigil.app.category": "browsers" };
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return browser;
  }
  const domain = /^https?:$/.test(parsed.protocol) ? registrableDomain(parsed.hostname) : null;
  if (!domain) {
    return browser;
  }
  return withoutSensitiveName({ ...browser, "url.registered_domain": domain });
}

/** `attributes`, with only a category in place of a site whose name says too much. */
function withoutSensitiveName(attributes: UsageAttributes): UsageAttributes {
  const domain = attributes["url.registered_domain"];
  const sensitive = domain && (HELP_SITES.has(domain) ? "health" : SENSITIVE_DOMAINS[domain]);
  return sensitive ? { "vigil.app.id": attributes["vigil.app.id"], "vigil.app.category": sensitive } : attributes;
}

export function emptyUsageState(): UsageState {
  return { active: null, records: [] };
}

/** Minutes that local time is ahead of UTC at `ms`. */
function localOffset(ms: number): number {
  return -new Date(ms).getTimezoneOffset();
}

/**
 * Credit the time since the last checkpoint to what had the user's attention, then start again with
 * `subject`, or with nothing while the user is idle or no browser window has the focus.
 */
export function switchTo(
  state: Readonly<UsageState>,
  subject: UsageAttributes | null,
  now: number,
  offsetAt: (ms: number) => number = localOffset,
): UsageState {
  const records = state.records.filter((record) => record.start_ms > now - MAX_AGE_MS).map((r) => ({ ...r }));
  const active = state.active;
  if (active && now > active.since && now - active.since <= MAX_UNWATCHED_MS) {
    for (let from = active.since; from < now; ) {
      const offset = offsetAt(from);
      const startMs = Math.floor((from + offset * 60_000) / BUCKET_MS) * BUCKET_MS - offset * 60_000;
      const to = Math.min(now, startMs + BUCKET_MS);
      addTo(records, {
        start_ms: startMs,
        utc_offset_min: offset,
        foreground_ms: to - from,
        attributes: active.attributes,
      });
      from = to;
    }
  }
  return { active: subject ? { attributes: subject, since: now } : null, records };
}

/** The records in the shape vigil-core reads, rounded down to whole seconds. */
export function usageReport(state: Readonly<UsageState>): UsageReport {
  const records = state.records
    .map((r) => ({
      start_unix_ts: r.start_ms / 1000,
      utc_offset_min: r.utc_offset_min,
      foreground_seconds: Math.floor(r.foreground_ms / 1000),
      attributes: r.attributes,
    }))
    .filter((r) => r.foreground_seconds > 0);
  return { records, events: [] };
}

/** The state that `switchTo` returned and was stored, or an empty one when `stored` is not that. */
export function readUsageState(stored: unknown): UsageState {
  if (!isObject(stored)) return emptyUsageState();
  const { active, records } = stored;
  if (!Array.isArray(records) || !records.every(isStoredRecord)) {
    return emptyUsageState();
  }
  if (active === null) {
    return { active, records: withoutSensitiveNames(records) };
  }
  if (!isObject(active) || !isNumber(active.since) || !isAttributes(active.attributes)) {
    return emptyUsageState();
  }
  return {
    active: { attributes: withoutSensitiveName(active.attributes), since: active.since },
    records: withoutSensitiveNames(records),
  };
}

/** `records`, some of which an earlier version may have stored with a name that is now left out. */
function withoutSensitiveNames(records: readonly StoredRecord[]): StoredRecord[] {
  const kept: StoredRecord[] = [];
  for (const record of records) {
    addTo(kept, { ...record, attributes: withoutSensitiveName(record.attributes) });
  }
  return kept;
}

/** Add the time of `added` to the record for the same hour and subject. There must never be two of them. */
function addTo(records: StoredRecord[], added: StoredRecord): void {
  const key = JSON.stringify(added.attributes);
  const record = records.find(
    (r) =>
      r.start_ms === added.start_ms && r.utc_offset_min === added.utc_offset_min && JSON.stringify(r.attributes) === key,
  );
  if (record) {
    record.foreground_ms += added.foreground_ms;
  } else {
    records.push(added);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

function isAttributes(value: unknown): value is UsageAttributes {
  if (!isObject(value)) return false;
  const domain = value["url.registered_domain"];
  return (
    value["vigil.app.id"] === BROWSER_APP_ID &&
    ["browsers", "finance", "health", "productivity"].includes(String(value["vigil.app.category"])) &&
    (domain === undefined || (typeof domain === "string" && registrableDomain(domain) === domain))
  );
}

function isStoredRecord(value: unknown): value is StoredRecord {
  return (
    isObject(value) &&
    isNumber(value.start_ms) &&
    isNumber(value.utc_offset_min) &&
    isNumber(value.foreground_ms) &&
    isAttributes(value.attributes)
  );
}
