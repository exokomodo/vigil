// Shows a user's week of time use, with its gaps and pauses. It takes no imports, so that its tests can
// load the source as well as the compiled file.

export interface TimeUseDay {
  date: string;
  weekday: string;
  categories: Record<string, number> | null;
  incomplete: boolean;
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
      const mark = day.incomplete ? `<br><span class="muted">incomplete</span>` : "";
      return `<th scope="col">${escape(day.weekday)}<br>${escape(day.date)}${mark}</th>`;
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
export function timeUseNotesHtml(week: WeeklyTimeUse, format: FormatDuration, escape: Escape): string {
  const parts: string[] = [
    `<p class="muted">From ${escape(week.from)} to ${escape(week.to)}, all devices together. A day marked incomplete overlaps a silent period, so a device may have used time it never reported.</p>`,
  ];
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
  parts.push(
    `<p>Limits reached: ${count(week.limits_reached)}. Overrides used: ${count(week.limits_overridden)}. Limits cannot be set yet, so no device reports them.</p>`
  );
  const s = week.silence;
  parts.push(
    `<p>Silent periods: ${s.gap_count} silent periods, ${format(s.silent_sec)} silent, ${format(s.server_down_sec)} while the server was down, ${s.sequence_gap_count} with skipped heartbeats.</p>`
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
