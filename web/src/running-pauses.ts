// Says on a device that a pause or a travel window runs, and until when. A signed pause is not yet a paused device, so
// each state has its own words, and what the server did not say is unknown and never "not paused".

import { type PickupReader, type PickupTimes, pickup } from "./grant-pickup.js";
import { escapeHtml, type ExitDevice, timeHtml } from "./readable.js";

export interface GivenPause {
  by_name: string;
  // Whether whoever signed it may still act for the user. If not, the server neither hands it out nor goes by it.
  issuer_may_act: boolean;
  answered_request: boolean;
  fetched_at: number | null;
  refused_at: number | null;
}

export interface RunningPause {
  device_id: string;
  kind: "pause" | "travel_window";
  until: number;
  // Null for an offline code, which the device reported as used.
  given: GivenPause | null;
}

/** What the server says is running by its own clock, also what a device refused or did not fetch. */
export interface RunningPauses {
  pauses: RunningPause[];
  // Devices for which something may run that the server cannot read.
  unreadable_device_ids: string[];
}

export interface PausedDevice extends ExitDevice {
  id: string;
  platform: string;
  last_heartbeat_at: number | null;
}

type Given = RunningPause & { given: GivenPause };
type State = "paused" | "waiting" | "withdrawn" | "refused";

// The clients that fetch grants. Vigil for anything else never says whether it has one.
const FETCHING_PLATFORMS = new Set(["linux", "android"]);

const UNKNOWN = "It is unknown whether blocking is paused here or a travel window runs, because";

const isGiven = (pause: RunningPause): pause is Given => pause.given !== null;

function latest<T extends RunningPause>(pauses: T[]): T | undefined {
  return pauses.reduce<T | undefined>((last, p) => (last && last.until >= p.until ? last : p), undefined);
}

function pauseState({ given }: RunningPause): State {
  if (given === null) return "paused";
  if (given.refused_at !== null) return "refused";
  if (given.fetched_at !== null) return "paused";
  return given.issuer_may_act ? "waiting" : "withdrawn";
}

function whoGave({ by_name, answered_request }: GivenPause): string {
  return `Given by ${by_name}, ${answered_request ? "in answer to a request" : "without a request"}.`;
}

function pickupText(pause: Given, device: PausedDevice, reader: PickupReader): string {
  const { fetched_at, refused_at } = pause.given;
  if (fetched_at === null && refused_at === null && !FETCHING_PLATFORMS.has(device.platform)) {
    return `It is unknown whether ${reader === "user" ? "your" : "the"} device has it, because Vigil on this kind of device does not say.`;
  }
  const times: PickupTimes = { fetched_at, refused_at, expires_at: pause.until };
  // It runs by the clock of the server, so the clock of this browser does not matter.
  return pickup(times, device.last_heartbeat_at, 0, reader).text;
}

function lineHtml(what: string, until: number, tone: string, badge: string, sentences: string[]): string {
  return `<div><strong>${what} until ${timeHtml(until)}</strong> <span class="badge ${tone}">${badge}</span><div class="muted">${escapeHtml(sentences.join(" "))}</div></div>`;
}

function pauseHtml(pause: RunningPause, device: PausedDevice, reader: PickupReader): string {
  if (!isGiven(pause)) {
    return lineHtml("Paused", pause.until, "badge-warn", "Blocking paused", [
      "Reporting goes on.",
      "The device reported that an offline code was used. Vigil does not know who gave the code, or whether the pause ended sooner.",
    ]);
  }
  const who = whoGave(pause.given);
  const has = pickupText(pause, device, reader);
  switch (pauseState(pause)) {
    case "paused":
      return lineHtml("Paused", pause.until, "badge-warn", "Blocking paused", ["Reporting goes on.", who, has]);
    case "refused":
      return lineHtml("Pause", pause.until, "badge-bad", "Refused by the device", [who, has]);
    case "withdrawn":
      return lineHtml("Pause", pause.until, "badge-warn", "Not handed out", [
        who,
        "They can no longer act here, so Vigil does not give it to the device any more. Vigil has no record that the device ever fetched it.",
      ]);
    case "waiting":
      return FETCHING_PLATFORMS.has(device.platform)
        ? lineHtml("Pause", pause.until, "badge-info", "Not fetched yet", [who, has])
        : lineHtml("Pause", pause.until, "badge-warn", "Unknown if it applies", [who, has]);
  }
}

/** The pause that ends last, then what would last longer if the device had it. */
function pausesHtml(pauses: RunningPause[], device: PausedDevice, reader: PickupReader): string {
  let shownUntil = 0;
  let html = "";
  for (const state of ["paused", "waiting", "withdrawn", "refused"] as const) {
    const last = latest(pauses.filter((pause) => pauseState(pause) === state));
    if (!last || last.until <= shownUntil) continue;
    shownUntil = last.until;
    html += pauseHtml(last, device, reader);
  }
  return html;
}

// The server applies a travel window itself, whatever the device did with it.
function travelHtml(windows: Given[], isPauseShown: boolean, device: PausedDevice, reader: PickupReader): string {
  const running = latest(windows.filter((w) => w.given.issuer_may_act));
  if (running) {
    const has =
      running.given.refused_at === null
        ? pickupText(running, device, reader)
        : "The device refused it, but Vigil still waits longer.";
    return lineHtml("Travel window", running.until, "badge-info", "Does not pause blocking", [
      "Vigil may wait longer before it says that the device is silent. Reporting goes on.",
      ...(isPauseShown ? ["The pause above is separate and has its own end."] : []),
      whoGave(running.given),
      has,
    ]);
  }
  const ended = latest(windows);
  if (!ended) return "";
  return lineHtml("Travel window", ended.until, "badge-warn", "Does not count", [
    whoGave(ended.given),
    "They can no longer act here, so Vigil does not go by it.",
  ]);
}

/** Until when blocking is paused on a device, `null` if it is not, or `undefined` if that is not known. */
export function pausedUntil(device: PausedDevice, running: RunningPauses | undefined): number | null | undefined {
  if (!running) return undefined;
  const pauses = running.pauses.filter((pause) => pause.device_id === device.id && pause.kind === "pause");
  const paused = latest(pauses.filter((pause) => pauseState(pause) === "paused"));
  if (paused) return paused.until;
  const mayHaveIt = pauses.some((pause) => pauseState(pause) === "waiting") && !FETCHING_PLATFORMS.has(device.platform);
  return mayHaveIt || running.unreadable_device_ids.includes(device.id) ? undefined : null;
}

/** What runs on a device now, or "" if the server says that nothing does. */
export function runningPausesHtml(
  device: PausedDevice,
  running: RunningPauses | undefined,
  reader: PickupReader = "ally"
): string {
  if (device.deadman_state === "unenrolled") return "";
  if (!running) return `<div>${UNKNOWN} that could not be loaded.</div>`;
  const own = running.pauses.filter((pause) => pause.device_id === device.id);
  const pauses = own.filter((pause) => pause.kind === "pause");
  const windows = own.filter(isGiven).filter((pause) => pause.kind === "travel_window");
  const pausesShown = pausesHtml(pauses, device, reader);
  const isPauseShown = pausesShown !== "";
  const unreadable = running.unreadable_device_ids.includes(device.id)
    ? `<div>${isPauseShown || windows.length > 0 ? "Something else may run here too, because" : UNKNOWN} this server cannot read one of the approvals or offline codes.</div>`
    : "";
  return pausesShown + travelHtml(windows, isPauseShown, device, reader) + unreadable;
}
