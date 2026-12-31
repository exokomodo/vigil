// The numbers at the top of both views. They must never look better than the facts, so what is left out or not known is said.

import { hasLeftAlone } from "./readable.js";
import { type PausedDevice, pausedUntil, type RunningPauses } from "./running-pauses.js";

interface PersonNumbers {
  user_id: string;
  clean_streak_days: number | null;
  protection_score: number | null;
}

/** Plain text. The page shows the notes below the value. */
export interface TopNumber {
  value: string;
  notes: string[];
}

/**
 * The lowest of the people an ally supports. If one of them has no number, that person may be the lowest, so the lowest
 * is not known. A person for whom the server sent nothing counts as one without a number.
 */
export function lowestOf(
  userIds: string[],
  people: PersonNumbers[],
  key: "clean_streak_days" | "protection_score",
  show: (value: number) => string
): TopNumber {
  const numbers = userIds.map((id) => people.find(({ user_id }) => user_id === id)?.[key]);
  const known = numbers.filter((value) => typeof value === "number");
  if (known.length === 0) return { value: "Unknown", notes: [] };
  const lowest = show(Math.min(...known));
  if (known.length === numbers.length) return { value: lowest, notes: [] };
  return {
    value: "Unknown",
    notes: [`Not known for ${numbers.length - known.length} of ${numbers.length} people`, `Lowest of the others: ${lowest}`],
  };
}

/** "Lowest" only where there is more than one person to compare. */
export function lowestLabel(name: string, people: number): string {
  return people > 1 ? `Lowest ${name}` : name;
}

/** How many enrolled devices are healthy. Blocking can be paused on a healthy device, so that stands beside the number. */
export function healthyDevices(devices: PausedDevice[], running: RunningPauses | undefined): TopNumber {
  const enrolled = devices.filter((d) => d.deadman_state !== "unenrolled");
  const healthy = enrolled.filter((d) => d.deadman_state === "healthy");
  const gone = devices.filter((d) => d.deadman_state === "unenrolled");
  const left = gone.filter(hasLeftAlone).length;
  const pauses = healthy.map((d) => pausedUntil(d, running));
  const paused = pauses.filter((until) => typeof until === "number").length;
  const unsure = pauses.filter((until) => until === undefined).length;
  const notes: [count: number, text: string][] = [
    [paused, "paused"],
    [unsure, "not known whether paused"],
    [gone.length - left, "released, not counted"],
    [left, "left alone, not counted"],
  ];
  return {
    value: `${healthy.length} / ${enrolled.length}`,
    notes: notes.filter(([count]) => count > 0).map(([count, text]) => `${count} ${text}`),
  };
}
