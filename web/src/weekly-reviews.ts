// The weekly review: a moderator looks at the last full week and says that they did, and the user sees that they
// did or did not. Loading or reading a page never makes a review, only the button does.

import { textEl } from "./elements.js";
import { reportFailure } from "./failure-messages.js";
import type { WeeklyTimeUse } from "./time-use.js";

export interface WeeklyReview {
  /** Dates on the user's calendar, `YYYY-MM-DD`. */
  from: string;
  to: string;
  /** `open`, `reviewed` or `missed`. */
  state: string;
  reviewed_on: string | null;
  /** Days of the week with time use known to the server when the review was made. */
  days_with_usage: number | null;
}

export interface OwnReview {
  review: WeeklyReview;
  note: string | null;
}

export interface ReviewPage {
  may_review: boolean;
  week: WeeklyTimeUse;
  /** The caller's own, the latest weeks first. */
  reviews: OwnReview[];
}

export interface ModeratorReview {
  moderator: string;
  review: WeeklyReview;
}

type Request = <T>(path: string, init?: RequestInit) => Promise<T>;

export interface ReviewConsole {
  request: Request;
  setStatus: (message: string, isError?: boolean) => void;
  /** Shows the week under the prefix `mod-review`, or why it is unknown. */
  showWeek: (week: WeeklyTimeUse | undefined, reason: string) => void;
}

function dayText(date: string, locale?: string): string {
  const day = new Date(`${date}T00:00:00Z`);
  if (Number.isNaN(day.getTime())) return date;
  return day.toLocaleDateString(locale, { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
}

function weekLater(date: string): string {
  const day = new Date(`${date}T00:00:00Z`);
  if (Number.isNaN(day.getTime())) return date;
  day.setUTCDate(day.getUTCDate() + 7);
  return day.toISOString().slice(0, 10);
}

/** The week as its first and last day. */
export function weekText({ from, to }: { from: string; to: string }, locale?: string): string {
  return `${dayText(from, locale)} to ${dayText(to, locale)}`;
}

/** What was known about the week. No data is never a good week. */
export function knownText(days: number | null): string {
  if (days === null) return "How much was known about the week then is unknown.";
  if (days === 0) return "No time use was reported by then, so how the week went is unknown.";
  if (days < 7) return `Time use was reported on ${days} of the 7 days by then. The others are unknown.`;
  return "Time use was reported on all 7 days.";
}

/** The badge and the sentence for a review, about `you` or about a moderator by name. */
export function reviewText(review: WeeklyReview, who: string | null, locale?: string): [string, string, string] {
  const name = who ?? "You";
  switch (review.state) {
    case "reviewed": {
      const when = review.reviewed_on === null ? "on an unknown day" : `on ${dayText(review.reviewed_on, locale)}`;
      return ["Reviewed", "badge-ok", `${name} reviewed this week ${when}. ${knownText(review.days_with_usage)}`];
    }
    case "missed":
      return ["Missed", "badge-warn", `${name} did not review this week.`];
    case "open":
      return ["Not yet", "badge-info", `${name} ${who === null ? "have" : "has"} not reviewed this week yet.`];
    default:
      return ["Unknown", "badge-info", `Whether ${who ?? "you"} reviewed this week is unknown.`];
  }
}

/** Why there is nothing to press, or what the button does. */
export function askText(page: ReviewPage, mayAct: boolean, locale?: string): string {
  const week = weekText(page.week, locale);
  if (page.may_review) return `The week from ${week} waits for your review. You have until the end of ${dayText(weekLater(page.week.to), locale)}.`;
  const own = page.reviews.find(({ review }) => review.to === page.week.to)?.review;
  if (own?.state === "reviewed") return `The week from ${week} is reviewed. The next one can be reviewed when it is over.`;
  if (!mayAct) return "Your role can only read, so no review is expected from you.";
  return `No review of the week from ${week} is expected from you, because no device was protected then or you were not an ally yet.`;
}

/** The weeks of the user's list, each with what every moderator did. */
export function byWeek(reviews: ModeratorReview[]): ModeratorReview[][] {
  const weeks = new Map<string, ModeratorReview[]>();
  for (const one of reviews) weeks.set(one.review.to, [...(weeks.get(one.review.to) ?? []), one]);
  return [...weeks.values()];
}

function required<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing required element #${id}`);
  return el as T;
}

function reviewLine(review: WeeklyReview, who: string | null): HTMLParagraphElement {
  const [badge, tone, sentence] = reviewText(review, who);
  const line = textEl("p", "");
  line.append(textEl("span", badge, `badge ${tone}`), ` ${sentence}`);
  return line;
}

const SELECT_FIRST = "Select a protected user to review their week.";
const NOT_LOADED = "Not loaded, so which weeks you reviewed is unknown.";

/** The card of a moderator, for the user selected in the console. */
export function setupModeratorReviews(page: ReviewConsole) {
  const ask = required<HTMLParagraphElement>("mod-review-ask");
  const form = required<HTMLFormElement>("mod-review-form");
  const note = required<HTMLTextAreaElement>("mod-review-note");
  const submit = required<HTMLButtonElement>("mod-review-submit");
  const list = required<HTMLDivElement>("mod-review-list");
  let latestLoad = 0;
  let shownUser = "";
  let mayAct = false;
  // The week that is on the page and waits for a review.
  let open: { userId: string; to: string } | null = null;

  function lock(): void {
    open = null;
    submit.disabled = true;
  }

  function say(text: string): void {
    lock();
    form.hidden = true;
    ask.textContent = text;
    list.replaceChildren();
    page.showWeek(undefined, "");
  }

  function render(userId: string, loaded: ReviewPage): void {
    ask.textContent = askText(loaded, mayAct);
    page.showWeek(loaded.week, "");
    open = loaded.may_review ? { userId, to: loaded.week.to } : null;
    form.hidden = !loaded.may_review;
    submit.disabled = !loaded.may_review;
    const rows = loaded.reviews.map(({ review, note: written }) => {
      const row = textEl("div", "", "card-row");
      const box = document.createElement("div");
      box.append(textEl("strong", weekText(review)), reviewLine(review, null));
      if (written !== null) box.append(textEl("p", `Your private note: ${written}`, "request-reason"));
      row.append(box);
      return row;
    });
    if (rows.length === 0) rows.push(textEl("div", "No review was expected from you yet.", "muted"));
    list.replaceChildren(textEl("h3", "Your Reviews"), ...rows);
  }

  async function show(userId: string, canAct: boolean): Promise<void> {
    const thisLoad = ++latestLoad;
    // What was written about one person must not be saved for another. A reload keeps it.
    if (userId !== shownUser) note.value = "";
    shownUser = userId;
    mayAct = canAct;
    if (!userId) {
      say(SELECT_FIRST);
      return;
    }
    lock();
    ask.textContent = "Loading the last full week…";
    try {
      const loaded = await page.request<ReviewPage>(pathOf(userId));
      if (thisLoad === latestLoad) render(userId, loaded);
    } catch (err) {
      if (thisLoad === latestLoad) say(reportFailure("mod_weekly_reviews", err));
    }
  }

  function showUnavailable(why = NOT_LOADED): void {
    latestLoad++;
    say(why);
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void sign();
  });

  async function sign(): Promise<void> {
    const signing = open;
    if (!signing) return;
    const thisLoad = ++latestLoad;
    lock();
    const written = note.value.trim();
    try {
      const loaded = await page.request<ReviewPage>(pathOf(signing.userId), {
        method: "POST",
        body: JSON.stringify(written ? { to: signing.to, note: written } : { to: signing.to }),
      });
      page.setStatus("Review saved. The person sees that you reviewed the week.");
      if (thisLoad !== latestLoad) return;
      note.value = "";
      render(signing.userId, loaded);
      ask.focus();
    } catch (err) {
      page.setStatus(reportFailure("sign_weekly_review", err), true);
      if (thisLoad !== latestLoad) return;
      open = signing;
      submit.disabled = false;
    }
  }

  return { show, showUnavailable };
}

function pathOf(userId: string): string {
  return `/api/v1/mod/users/${encodeURIComponent(userId)}/weekly-reviews`;
}

/** The card of a user. */
export function setupUserReviews(request: Request) {
  const box = required<HTMLDivElement>("user-reviews-list");
  let latestLoad = 0;

  function say(text: string): void {
    box.replaceChildren(textEl("p", text, "muted"));
  }

  async function show(userId: string): Promise<void> {
    const thisLoad = ++latestLoad;
    say("Loading who reviewed your week…");
    try {
      const reviews = await request<ModeratorReview[]>(`/api/v1/user/${encodeURIComponent(userId)}/weekly-reviews`);
      if (thisLoad !== latestLoad) return;
      if (reviews.length === 0) {
        say("No review was expected yet. The first one is for the first full week with a protected device and an ally.");
        return;
      }
      box.replaceChildren(
        ...byWeek(reviews).map((week) => {
          const row = textEl("div", "", "card-row");
          const lines = document.createElement("div");
          lines.append(
            textEl("strong", weekText(week[0].review)),
            ...week.map(({ moderator, review }) => reviewLine(review, moderator))
          );
          row.append(lines);
          return row;
        })
      );
    } catch (err) {
      if (thisLoad === latestLoad) say(reportFailure("user_weekly_reviews", err));
    }
  }

  function showUnavailable(why = "Not loaded, so who reviewed your week is unknown."): void {
    latestLoad++;
    say(why);
  }

  return { show, showUnavailable };
}
