// A person's time in apps by day and by week, and the goals that they set for themselves. Only the person sees goals.
// Every bar has its number as text below it. What was not measured is never shown as none, and never counts as a goal met.

import { button, textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import { APP_CATEGORIES } from "./limit-rules.js";
import { formatDuration, localDay } from "./readable.js";

export interface TrendDay {
  date: string;
  state: string;
  categories: Record<string, number> | null;
  hours_measured: number | null;
}

export interface Change {
  days: number;
  incomplete: boolean;
  categories: Record<string, number>;
}

export interface TrendWeek {
  from: string;
  to: string;
  days: TrendDay[];
  change: Change | null;
}

export interface GoalProgress {
  id: string;
  app_category: string;
  daily_minutes: number;
  set_at: number;
  days: { date: string; outcome: string }[];
}

export interface Trends {
  user_id: string;
  kept_from: string;
  /** Newest first. */
  weeks: TrendWeek[];
  devices_without_reports: string[];
  goals: GoalProgress[];
}

export interface TrendsPage {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean, field?: string) => void;
}

/** A day of a week, or a whole week among others. */
export interface Column {
  label: string;
  state: string;
  categories: Record<string, number> | null;
  /** Whether time may be missing from it, apart from days that are not over. */
  isIncomplete: boolean;
  /** The dates that it stands for. */
  dates: string[];
  /** In how many of the 24 hours of a single day a device was measuring, or null if that is not known. */
  hours: number | null;
}

/** The choice that shows weeks beside each other. */
const ALL_WEEKS = "weeks";

/** As many weeks as days, so that both fit on a phone. */
const WEEKS_SIDE_BY_SIDE = 7;

const SIGN_IN_FIRST = "Sign in first.";
const NOT_LOADED = "Not loaded, so your time is unknown.";
const GOALS_NOT_LOADED = "Not loaded, so it is unknown which goals you have.";

const utc = (date: string, options: Intl.DateTimeFormatOptions, locale?: string): string =>
  new Date(`${date}T00:00:00Z`).toLocaleDateString(locale, { ...options, timeZone: "UTC" });

function duration(secs: number): string {
  if (secs <= 0) return "none";
  return secs < 60 ? "under 1m" : formatDuration(secs - (secs % 60));
}

function counted(n: number, unit: string): string {
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

function add(totals: Record<string, number>, more: Record<string, number>): Record<string, number> {
  const sum = { ...totals };
  for (const [category, secs] of Object.entries(more)) sum[category] = (sum[category] ?? 0) + secs;
  return sum;
}

/** The states of a day from which no time is missing up to now. */
const WHOLE_SO_FAR = new Set(["full", "today", "future"]);

/** What is known of several days together. */
export function together(label: string, days: TrendDay[]): Column {
  const known = days.flatMap((day) => (day.categories === null ? [] : [day.categories]));
  const states = new Set(days.map((day) => day.state));
  let state = "partial";
  if (states.size === 1) state = days[0].state;
  else if (states.has("today") || states.has("future")) state = "today";
  return {
    label,
    state,
    categories: known.length === 0 ? null : known.reduce(add, {}),
    isIncomplete: state !== "not_kept" && days.some((day) => !WHOLE_SO_FAR.has(day.state)),
    dates: days.map((day) => day.date),
    hours: days.length === 1 ? (days[0].hours_measured ?? null) : null,
  };
}

export function columnsOfWeek(week: TrendWeek, locale?: string): Column[] {
  return week.days.map((day) => together(utc(day.date, { weekday: "short", day: "numeric" }, locale), [day]));
}

export function columnsOfWeeks(weeks: TrendWeek[], locale?: string): Column[] {
  return weeks
    .slice(0, WEEKS_SIDE_BY_SIDE)
    .reverse()
    .map((week) => together(utc(week.from, { day: "numeric", month: "short" }, locale), week.days));
}

/** The number under a bar, and a second line if the number alone would say too much. */
export function cellText(column: Column, category: string): [string, string] {
  if (column.state === "future") return ["to come", ""];
  if (column.state === "not_kept") return ["deleted", ""];
  if (column.categories === null) return ["not known", column.state === "today" ? "so far" : ""];
  const time = duration(column.categories[category] ?? 0);
  if (column.state === "full") return [time, ""];
  return [time, column.state === "today" ? "so far" : "in part"];
}

/** The categories with time in any column, most time first. */
export function categoriesOf(columns: Column[]): string[] {
  const totals = columns.reduce<Record<string, number>>((sum, column) => add(sum, column.categories ?? {}), {});
  return Object.keys(totals)
    .filter((category) => totals[category] > 0)
    .sort((a, b) => totals[b] - totals[a] || a.localeCompare(b));
}

/** The time of all columns together. It is "at least" as soon as some may be missing. */
export function totalText(columns: Column[], category: string): string {
  const over = columns.filter((column) => column.state !== "future");
  const secs = over.reduce((sum, column) => sum + (column.categories?.[category] ?? 0), 0);
  const isWhole = over.every((column) => !column.isIncomplete && column.categories !== null);
  return isWhole ? duration(secs) : `at least ${duration(secs)}`;
}

/** How the time in a category differs from the week before, in plain words. */
export function changeText(change: Change, category: string): string {
  const than = change.days === 7 ? "the week before" : `on the same ${change.days === 1 ? "day" : `${change.days} days`} of the week before`;
  const secs = change.categories[category] ?? 0;
  const said =
    Math.abs(secs) < 60
      ? `About as much ${category} as ${than}.`
      : `${duration(Math.abs(secs))} ${secs < 0 ? "less" : "more"} ${category} than ${than}.`;
  return change.incomplete ? `${said} This is incomplete, because not every day was measured in full.` : said;
}

/** Why there is no comparison, or nothing if there is one. */
export function noChangeText(trends: Trends, index: number): string {
  if (trends.weeks[index].change !== null) return "";
  if (index === trends.weeks.length - 1) return "There is no earlier week to compare with.";
  if (index === 0 && trends.weeks[0].days.every((day) => day.state === "today" || day.state === "future")) {
    return "No day of this week is over, so there is nothing to compare yet.";
  }
  return "This week cannot be compared with the one before, because no weekday has time from both.";
}

/** On how many of `days` a goal was met. Nothing here counts days in a row. */
export function goalCounts(days: GoalProgress["days"]): string {
  const count = (outcome: string): number => days.filter((day) => day.outcome === outcome).length;
  const said = [`met on ${counted(count("met"), "day")}`];
  if (count("within") > 0) {
    said.push(
      `at or under your goal in the time that was measured, on ${counted(count("within"), "day")}, but part of ${count("within") === 1 ? "that day" : "those days"} was not measured`
    );
  }
  if (count("over") > 0) said.push(`more time on ${counted(count("over"), "day")}`);
  if (count("unknown") > 0) {
    said.push(`not known for ${counted(count("unknown"), "day")}, because no time in apps was reported`);
  }
  if (count("today") > 0) said.push("today is not over");
  return `${said.join("; ")}.`;
}

export function goalLines(goal: GoalProgress, thisWeek: string, locale?: string): string[] {
  const now = goal.days.filter((day) => day.date >= thisWeek);
  const lines = [`This week: ${goalCounts(now)}`];
  if (now.length < goal.days.length) {
    const since = utc(goal.days[0].date, { day: "numeric", month: "long", year: "numeric" }, locale);
    lines.push(`Since ${since}: ${goalCounts(goal.days)}`);
  }
  return lines;
}

const OUTCOMES: Record<string, string> = { met: "met", within: "under, in part", over: "more", unknown: "not known", today: "not over" };

/** How a goal went in one column. */
export function goalCell(goal: GoalProgress, column: Column): string {
  const days = goal.days.filter((day) => column.dates.includes(day.date));
  if (days.length === 0) return "–";
  if (column.dates.length === 1) return OUTCOMES[days[0].outcome] ?? "not known";
  const count = (outcome: string): number => days.filter((day) => day.outcome === outcome).length;
  return `met on ${count("met")}${count("within") > 0 ? `; under, in part, on ${count("within")}` : ""}`;
}

/** What a reader has to know about the days that are shown. */
export function gapsText(columns: Column[], unit: string): string {
  const missing = columns.filter((column) => column.isIncomplete);
  if (missing.length === 0) return "";
  const names = missing
    .map(({ label, hours }) => (hours === null || hours >= 24 ? label : `${label} (measured ${hours} of 24 hours)`))
    .join(", ");
  return `Not measured in full: ${names}. More time may have been spent ${unit === "week" ? "in" : "on"} ${missing.length === 1 ? `that ${unit}` : `those ${unit}s`}. A day counts as measured in full only if each of your devices reported for all of it. A computer that was off or asleep for a while did not, because Vigil cannot tell that from being switched off itself.`;
}

/** Why no day can be measured in full, for the devices that never reported time in apps. */
export function silentText(names: string[]): string {
  if (names.length === 0) return "";
  const they = names.length === 1 ? "it is" : "they are";
  return `Never reported time in apps: ${names.join(", ")}. While ${they} enrolled, no day is measured in full.`;
}

function find<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function rowOf(name: string, cells: HTMLElement[]): HTMLElement {
  const row = document.createElement("tr");
  const head = document.createElement("th");
  head.scope = "row";
  head.append(textEl("span", name, "visually-hidden"));
  row.append(head, ...cells);
  return row;
}

/** One category: a bar and its number for each column. `most` is the time that a bar of full height stands for. */
function categoryChart(category: string, columns: Column[], most: number, goal: GoalProgress | undefined): HTMLElement {
  const table = textEl("table", "", "trend-table");
  const head = document.createElement("tr");
  head.append(textEl("td", ""));
  const bars = columns.map((column) => {
    const label = textEl("th", column.label);
    label.scope = "col";
    head.append(label);
    const secs = column.categories?.[category] ?? 0;
    const plot = textEl("div", "", "trend-plot");
    plot.setAttribute("aria-hidden", "true");
    if (secs > 0) {
      const bar = textEl("div", "", column.state === "full" ? "trend-bar" : "trend-bar trend-bar-part");
      bar.style.blockSize = `${(secs / most) * 100}%`;
      plot.append(bar);
    }
    const goalSecs = (goal?.daily_minutes ?? 0) * 60;
    if (goal && column.dates.length === 1 && goalSecs <= most) {
      const line = textEl("div", "", "trend-goal");
      line.style.insetBlockEnd = `${(goalSecs / most) * 100}%`;
      plot.append(line);
    }
    const cell = document.createElement("td");
    const [time, note] = cellText(column, category);
    cell.append(plot, textEl("div", time));
    if (note) cell.append(textEl("div", note, "muted"));
    return cell;
  });
  const body = document.createElement("tbody");
  body.append(rowOf("Time", bars));
  if (goal) {
    body.append(rowOf(`Goal, at most ${duration(goal.daily_minutes * 60)} a day`, columns.map((column) => textEl("td", goalCell(goal, column)))));
  }
  const top = document.createElement("thead");
  top.append(head);
  table.append(top, body);
  return table;
}

export function setupTrends(page: TrendsPage) {
  const choice = find<HTMLSelectElement>("user-trends-week");
  const notes = find<HTMLDivElement>("user-trends-notes");
  const charts = find<HTMLDivElement>("user-trends-charts");
  const goalList = find<HTMLDivElement>("user-goals-list");
  const form = find<HTMLFormElement>("user-goal-form");
  const category = find<HTMLSelectElement>("user-goal-category");
  const minutes = find<HTMLInputElement>("user-goal-minutes");
  let latest = 0;
  let userId = "";
  let trends: Trends | undefined;
  let deviceName: (id: string) => string = (id) => id;

  const pathOf = (rest: string): string => `/api/v1/user/${encodeURIComponent(userId)}/${rest}`;
  const muted = (text: string): HTMLElement => textEl("p", text, "muted");

  category.replaceChildren(
    ...APP_CATEGORIES.filter((name) => name !== "uncategorized").map((name) => {
      const option = textEl("option", name);
      option.value = name;
      option.defaultSelected = name === "social";
      return option;
    })
  );

  function say(time: string, goals: string): void {
    trends = undefined;
    choice.replaceChildren();
    notes.replaceChildren();
    charts.replaceChildren(muted(time));
    goalList.replaceChildren(muted(goals));
  }

  function renderChoice({ weeks }: Trends): void {
    const chosen = choice.value;
    const day = (date: string): string => utc(date, { day: "numeric", month: "short" });
    const options: [string, string][] = weeks.map((week, n) => [
      week.from,
      n === 0 ? "This week" : `${n === 1 ? "Last week: " : ""}${day(week.from)} to ${day(week.to)}`,
    ]);
    if (weeks.length > 1) options.push([ALL_WEEKS, "Weeks side by side"]);
    choice.replaceChildren(
      ...options.map(([value, text]) => {
        const option = textEl("option", text);
        option.value = value;
        return option;
      })
    );
    choice.value = options.some(([value]) => value === chosen) ? chosen : weeks[0].from;
  }

  function renderCharts(): void {
    if (!trends) return;
    const { weeks, goals, devices_without_reports, kept_from } = trends;
    const isWeeks = choice.value === ALL_WEEKS;
    const index = Math.max(0, weeks.findIndex((week) => week.from === choice.value));
    const columns = isWeeks ? columnsOfWeeks(weeks) : columnsOfWeek(weeks[index]);
    const change = isWeeks ? null : weeks[index].change;
    const said = [
      isWeeks ? "" : noChangeText(trends, index),
      gapsText(columns, isWeeks ? "week" : "day"),
      silentText(devices_without_reports.map(deviceName)),
      columns.some((column) => column.state === "not_kept")
        ? `Time from before ${utc(kept_from, { day: "numeric", month: "long", year: "numeric" })} is no longer shown.`
        : "",
    ];
    notes.replaceChildren(...said.filter((text) => text !== "").map((text) => textEl("p", text)));

    const categories = categoriesOf(columns);
    if (categories.length === 0) {
      const isKnown = columns.some((column) => column.categories !== null);
      charts.replaceChildren(muted(isKnown ? "No time in apps was measured." : "No device reported time in apps, so it is unknown."));
      return;
    }
    const most = Math.max(...columns.flatMap((column) => Object.values(column.categories ?? {})));
    charts.replaceChildren(
      ...categories.map((name) => {
        const section = document.createElement("section");
        section.className = "trend";
        section.append(textEl("h3", `${name}: ${totalText(columns, name)}`));
        if (change) section.append(textEl("p", changeText(change, name)));
        const goal = goals.find((one) => one.app_category === name);
        section.append(categoryChart(name, columns, most, goal));
        if (goal) {
          const line = isWeeks ? " The last row says on how many days you met it." : " The dashed line is your goal, if it fits in the chart. The last row says for each day whether you met it.";
          section.append(muted(`Your goal: at most ${duration(goal.daily_minutes * 60)} a day.${line}`));
        }
        return section;
      })
    );
  }

  async function remove(goal: GoalProgress): Promise<void> {
    try {
      await page.request(pathOf(`goals/${encodeURIComponent(goal.id)}`), { method: "DELETE" });
      page.setStatus("Goal removed");
      await load();
    } catch (err) {
      page.setStatus(reportFailure("user_remove_goal", err), true);
    }
  }

  function renderGoals({ goals, weeks }: Trends): void {
    if (goals.length === 0) {
      goalList.replaceChildren(muted("You have no goal."));
      return;
    }
    goalList.replaceChildren(
      ...goals.map((goal) => {
        const name = `At most ${duration(goal.daily_minutes * 60)} of ${goal.app_category} a day`;
        const row = textEl("div", "", "card-row");
        const text = document.createElement("div");
        text.append(
          textEl("strong", name),
          ...goalLines(goal, weeks[0].from).map((line) => textEl("div", line)),
          textEl("div", `Set on ${localDay(goal.set_at)}. Days before that do not count.`, "muted")
        );
        const removeButton = button("Remove", () => remove(goal));
        removeButton.setAttribute("aria-label", `Remove the goal: ${name}`);
        row.append(text, removeButton);
        return row;
      })
    );
  }

  async function load(): Promise<void> {
    const thisLoad = ++latest;
    try {
      const loaded = await page.request<Trends>(pathOf("trends"));
      if (thisLoad !== latest) return;
      trends = loaded;
      renderChoice(loaded);
      renderCharts();
      renderGoals(loaded);
    } catch (err) {
      if (thisLoad !== latest) return;
      say(reportFailure("user_trends", err), GOALS_NOT_LOADED);
    }
  }

  async function show(user: string, label: (id: string) => string): Promise<void> {
    userId = user;
    deviceName = label;
    say("Loading your time…", "Loading your goals…");
    await load();
  }

  async function submit(): Promise<void> {
    if (!userId) {
      page.setStatus(SIGN_IN_FIRST, true);
      return;
    }
    const daily = Number(minutes.value);
    if (!Number.isInteger(daily) || daily < 1 || daily > 1440) {
      page.setStatus("Write the minutes as a whole number from 1 to 1440, which is a whole day.", true, "goal_minutes");
      return;
    }
    try {
      await page.request(pathOf("goals"), {
        method: "POST",
        body: JSON.stringify({ app_category: category.value, daily_minutes: daily }),
      });
      page.setStatus(`Goal saved: at most ${duration(daily * 60)} of ${category.value} a day`);
      minutes.value = "";
      await load();
    } catch (err) {
      page.setStatus(reportFailure("user_set_goal", err), true);
    }
  }

  function showUnavailable(): void {
    latest++;
    userId = "";
    say(NOT_LOADED, GOALS_NOT_LOADED);
  }

  choice.addEventListener("change", renderCharts);
  return { form, submit, show, showUnavailable };
}
