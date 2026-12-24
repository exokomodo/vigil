// Describes the time that grants and offline codes gave a device.

export interface PauseSummary {
  paused_sec: number;
  travel_sec: number;
  unreadable_count: number;
}

export interface GapGrant {
  kind: "travel_window" | "pause";
  grant_id: string | null;
  covered_sec: number;
}

type FormatDuration = (totalSecs: number) => string;

export function pauseTotalText(pauses: PauseSummary, format: FormatDuration): string {
  const parts: string[] = [];
  if (pauses.paused_sec > 0) parts.push(`${format(pauses.paused_sec)} under a pause of filtering`);
  if (pauses.travel_sec > 0) parts.push(`${format(pauses.travel_sec)} in a travel window`);
  const total =
    parts.length > 0
      ? `In the same time, all devices together: ${parts.join(", ")}.`
      : "In the same time: no pause of filtering and no travel window.";
  return pauses.unreadable_count > 0
    ? `${total} There may be more: this server could not read ${pauses.unreadable_count} of the grants and offline codes.`
    : total;
}

export function gapGrantNote(grant: GapGrant, gapSecs: number, format: FormatDuration): string {
  const part = grant.covered_sec >= gapSecs ? "all" : format(grant.covered_sec);
  if (grant.grant_id === null) {
    return `The device reports a pause by offline code during ${part} of it.`;
  }
  const kind = grant.kind === "travel_window" ? "A travel window" : "A pause of filtering";
  return `${kind} was approved for ${part} of it (grant ${grant.grant_id}).`;
}
