// Shows a user's week of time use, with its gaps and pauses. It takes no imports, so that its tests can
// load the source as well as the compiled file.

export interface TimeUseDay {
  date: string;
  weekday: string;
  categories: Record<string, number> | null;
  unread_seconds: number | null;
  unread_not_stated: boolean;
  browser_reported_seconds: number | null;
  incomplete: boolean;
}

export interface AppLimit {
  id: string;
  apps: string[];
  daily_budget_minutes?: number;
  blocked_schedules?: { days: string[]; block_start_local: string; block_end_local: string }[];
  max_opens_per_day?: number;
  cool_down_minutes?: number;
  include_websites?: boolean;
  mode: string;
}

export interface DeviceLimits {
  device_id: string;
  device_name: string;
  policy_version: number | null;
  limits: AppLimit[] | null;
}

export interface WeeklyTimeUse {
  user_id: string;
  from: string;
  to: string;
  utc_offset_min: number;
  generated_at: number;
  days: TimeUseDay[];
  baseline_days: number;
  usual: Record<string, number> | null;
  outliers: string[];
  uncategorized_apps: { app_id: string; foreground_seconds: number }[];
  uncategorized_apps_not_shown: number;
  signed_limits: DeviceLimits[];
  limits_reached: number | null;
  limits_overridden: number | null;
  devices: { device_id: string; last_report_at: number | null; refused_items: number }[];
  silence: {
    gap_count: number;
    open_gap_count: number;
    sequence_gap_count: number;
    silent_sec: number;
    server_down_sec: number;
  };
  pauses: { paused_sec: number; travel_sec: number; unreadable_count: number };
}

type FormatDuration = (totalSecs: number) => string;
type Escape = (text: string) => string;
type DeviceLabel = (id: string) => string;

// Seconds of a day that only a browser reported, or 0 for less than a minute.
function browserReported(day: TimeUseDay): number {
  const secs = day.browser_reported_seconds ?? 0;
  return secs >= 60 ? secs : 0;
}

// The inside of a table: one row per category and one column per day. A day without reports is
// "unknown"; a category missing on a day with reports is zero.
export function timeUseTableHtml(week: WeeklyTimeUse, format: FormatDuration, escape: Escape): string {
  const totals = new Map<string, number>();
  for (const day of week.days) {
    for (const [category, secs] of Object.entries(day.categories ?? {})) {
      totals.set(category, (totals.get(category) ?? 0) + secs);
    }
  }
  const categories = [...totals.keys()].sort(
    (a, b) => (totals.get(b) ?? 0) - (totals.get(a) ?? 0) || a.localeCompare(b)
  );
  const head = week.days
    .map((day) => {
      const marks = [
        ...(browserReported(day) > 0 ? [`${format(browserReported(day))} reported<br>by the browser`] : []),
        ...((day.unread_seconds ?? 0) >= 60 ? [`${format(day.unread_seconds ?? 0)} not measured`] : []),
        ...(day.incomplete ? ["incomplete"] : []),
      ];
      const shown = marks.map((mark) => `<br><span class="muted">${mark}</span>`).join("");
      return `<th scope="col">${escape(day.weekday)}<br>${escape(day.date)}${shown}</th>`;
    })
    .join("");
  if (categories.length === 0) {
    return `<thead><tr><th scope="col">Category</th>${head}</tr></thead><tbody><tr><td colspan="${week.days.length + 1}" class="muted">No device reported time use in this week, so every day is unknown.</td></tr></tbody>`;
  }
  const rows = categories
    .map((category) => {
      const cells = week.days
        .map((day) =>
          day.categories === null ? "<td>unknown</td>" : `<td>${format(day.categories[category] ?? 0)}</td>`
        )
        .join("");
      return `<tr><th scope="row">${escape(category)}</th>${cells}</tr>`;
    })
    .join("");
  return `<thead><tr><th scope="col">Category</th>${head}</tr></thead><tbody>${rows}</tbody>`;
}

// Outliers, limits, gaps and pauses for the same week.
export function timeUseNotesHtml(
  week: WeeklyTimeUse,
  format: FormatDuration,
  escape: Escape,
  label: DeviceLabel
): string {
  const parts: string[] = [
    `<p class="muted">From ${escape(week.from)} to ${escape(week.to)}, all devices together. A day marked incomplete overlaps a silent period, so a device may have used time it never reported. Time not measured is when a device was on, but could not tell which app was in front.</p>`,
  ];
  const fromBrowser = week.days.some((day) => browserReported(day) > 0);
  if (fromBrowser) {
    parts.push(
      '<p class="muted">Time marked as reported by the browser is part of the totals. It was not measured by the device.</p>'
    );
  }
  if (week.days.some((day) => day.unread_not_stated)) {
    parts.push("<p>On some days a device did not say how much time it could not measure.</p>");
  }
  if (week.usual === null) {
    parts.push(
      `<p>Not enough earlier usage to compare with yet: ${week.baseline_days} days with usage in the four weeks before.</p>`
    );
  } else if (week.outliers.length === 0) {
    parts.push("<p>No day stood out against the usual of the four weeks before.</p>");
  } else {
    parts.push(`<ul>${week.outliers.map((line) => `<li>${escape(line)}</li>`).join("")}</ul>`);
  }
  const count = (n: number | null): string => (n === null ? "unknown" : String(n));
  const notCounted = fromBrowser ? " A limit that names one browser does not count time that only the browser reported." : "";
  parts.push(
    `<p>Limits reached: ${count(week.limits_reached)}. Overrides used: ${count(week.limits_overridden)}. Only Vigil on Linux measures app limits so far.${notCounted}</p>`
  );
  parts.push(uncategorizedAppsHtml(week, format, escape));
  parts.push(signedLimitsHtml(week.signed_limits, escape, label));
  const s = week.silence;
  parts.push(
    `<p>Silent periods: ${s.gap_count} silent ${s.gap_count === 1 ? "period" : "periods"}, ${format(s.silent_sec)} silent, ${format(s.server_down_sec)} while the server was down, ${s.sequence_gap_count} with skipped heartbeats.</p>`
  );
  const p = week.pauses;
  const unreadable =
    p.unreadable_count > 0
      ? ` There may be more: this server could not read ${p.unreadable_count} of the grants and offline codes.`
      : "";
  parts.push(
    `<p>Pauses: ${format(p.paused_sec)} under a pause of filtering, ${format(p.travel_sec)} in a travel window.${unreadable}</p>`
  );
  return parts.join("");
}

// The apps that Vigil has no category for, so that a person can say what they are.
function uncategorizedAppsHtml(week: WeeklyTimeUse, format: FormatDuration, escape: Escape): string {
  const heading = "<h3>Apps Without a Category</h3>";
  if (week.days.every((day) => day.categories === null)) {
    return `${heading}<p>Unknown, because no device reported time use in this week.</p>`;
  }
  if (week.uncategorized_apps.length === 0) {
    return `${heading}<p>None in the time that was reported.</p>`;
  }
  const items = week.uncategorized_apps
    .map((app) => `<li>${escape(app.app_id)}: ${format(app.foreground_seconds)}</li>`)
    .join("");
  const more =
    week.uncategorized_apps_not_shown > 0
      ? `<p>${week.uncategorized_apps_not_shown} more with less time are not shown.</p>`
      : "";
  return `${heading}<p>Vigil does not know what these apps are for, so a limit on a kind of app, such as social or video, does not cover them. A limit can name one of them by the name shown here.</p><ul>${items}</ul>${more}`;
}

// The app limits in the policy that the moderator signed, by device. Devices with the same limits share a
// list.
export function signedLimitsHtml(devices: DeviceLimits[], escape: Escape, label: DeviceLabel): string {
  if (devices.length === 0) return "<p>App limits: no device is enrolled.</p>";
  const byText = new Map<string, string[]>();
  for (const device of devices) {
    const text = deviceLimitsHtml(device, escape);
    byText.set(text, [...(byText.get(text) ?? []), escape(label(device.device_id))]);
  }
  const lists = [...byText].map(([text, names]) => `<p>${names.join(", ")}: ${text}`).join("");
  return `<h3>App Limits in the Signed Policy</h3>${lists}`;
}

function deviceLimitsHtml(device: DeviceLimits, escape: Escape): string {
  if (device.policy_version === null) return "no policy is signed yet.</p>";
  if (device.limits === null) return "unknown, because the server could not read the policy.</p>";
  if (device.limits.length === 0) return "the policy sets no app limits.</p>";
  return `</p><ul>${device.limits.map((limit) => `<li>${escape(limitText(limit))}</li>`).join("")}</ul>`;
}

const DAY_NAMES: Record<string, string> = {
  mon: "Monday",
  tue: "Tuesday",
  wed: "Wednesday",
  thu: "Thursday",
  fri: "Friday",
  sat: "Saturday",
  sun: "Sunday",
};

// One limit as a sentence, such as "social and video apps: at most 90 minutes a day. A warning only."
export function limitText(limit: AppLimit): string {
  const categories = limit.apps.filter((app) => app.startsWith("category:")).map((app) => app.slice(9));
  const apps = limit.apps.filter((app) => !app.startsWith("category:"));
  const covered = [...(categories.length > 0 ? [`${joined(categories)} apps`] : []), ...apps];
  const rules: string[] = [];
  if (limit.daily_budget_minutes !== undefined) {
    const websites = limit.include_websites ? ", together with websites of the same kind" : "";
    rules.push(`at most ${counted(limit.daily_budget_minutes, "minute")} a day${websites}`);
  }
  if (limit.max_opens_per_day !== undefined) {
    rules.push(`opened at most ${counted(limit.max_opens_per_day, "time")} a day`);
  }
  if (limit.cool_down_minutes !== undefined) {
    rules.push(`${counted(limit.cool_down_minutes, "minute")} of waiting after each use`);
  }
  for (const s of limit.blocked_schedules ?? []) {
    const days = s.days.length === 7 ? "every day" : `on ${joined(s.days.map((day) => DAY_NAMES[day] ?? day))}`;
    rules.push(
      s.block_start_local === s.block_end_local
        ? `not at all ${days}`
        : `not from ${s.block_start_local} to ${s.block_end_local} ${days}`
    );
  }
  const mode =
    limit.mode === "strict"
      ? "Meant to block until it resets or a moderator allows more."
      : limit.mode === "soft"
        ? "A warning only."
        : `Mode: ${limit.mode}.`;
  return `${joined(covered)}: ${rules.length > 0 ? rules.join("; ") : "no rule this page knows"}. ${mode}`;
}

function counted(n: number, unit: string): string {
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

function joined(words: string[]): string {
  return words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}
