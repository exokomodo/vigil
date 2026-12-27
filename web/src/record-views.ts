// Says how lately each moderator opened the user's record.

export interface ModeratorViews {
  display_name: string;
  last_viewed_day: number | null;
  days_viewed: number;
}

const SECS_PER_DAY = 86_400;

/// The server counts whole UTC days, so the day is shown in UTC as well.
export function recordViewText(views: ModeratorViews, nowSecs: number, locale?: string): string {
  if (views.last_viewed_day === null) return "No visit to your record has been recorded.";
  if (views.days_viewed > 0) {
    const days = views.days_viewed === 1 ? "1 day" : `${views.days_viewed} days`;
    return `Opened your record on ${days} in the last 7. Latest: ${dayText(views.last_viewed_day, locale)}.`;
  }
  const daysAgo = Math.floor(nowSecs / SECS_PER_DAY) - Math.floor(views.last_viewed_day / SECS_PER_DAY);
  return `Has not opened your record for ${daysAgo} days. Latest: ${dayText(views.last_viewed_day, locale)}.`;
}

export function dayText(dayStart: number, locale?: string): string {
  return new Date(dayStart * 1000).toLocaleDateString(locale, {
    weekday: "long",
    day: "numeric",
    month: "long",
    timeZone: "UTC",
  });
}
