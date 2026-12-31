// Shows the allies who is leaving Vigil alone, how far that is and who has seen it. Nothing here can stop an exit or
// change its wait. The server sends fixed words, and one that this page does not know is said to be unknown.

import { reportFailure } from "./failure-messages.js";
import { escapeHtml, type ExitDevice, type TimeFormat, timeHtml } from "./readable.js";

export interface ExitStep {
  step: string;
  received_at: number;
  allies_told: number;
}

export interface SeenBy {
  moderator_id: string;
  display_name: string;
  seen_at: number;
}

export interface SoloExit {
  exit_id: string;
  state: string;
  wait_secs: number;
  ends_at: number;
  refused_at: number | null;
  // Oldest first.
  steps: ExitStep[];
  seen_by: SeenBy[];
}

export interface RefusedNotice {
  exit_id: string;
  step: string;
  reason: string;
  refused_at: number;
}

export interface DeviceExits {
  device_id: string;
  // Newest first.
  exits: SoloExit[];
  exits_not_shown: number;
  comparison: { result: string; difference: string | null; without_server_since: number | null };
  // Newest first.
  refused_notices: RefusedNotice[];
  refused_notices_not_shown: number;
}

export interface Ally {
  moderator_id: string;
  display_name: string;
}

export interface SoloExits {
  allies: Ally[];
  devices: DeviceExits[];
}

export interface LeavingDevice extends ExitDevice {
  id: string;
  name: string;
  last_heartbeat_at: number | null;
}

interface Person {
  id: string;
  display_name: string;
}

interface SoloExitsConsole {
  request: <T>(path: string, init?: RequestInit) => Promise<T>;
  setStatus: (message: string, isError?: boolean) => void;
}

/** What a device and its exits are shown with. */
export interface ExitContext {
  allies: Ally[];
  ownId: string;
  person: string;
  // `undefined` if the dashboard does not have the device.
  device: LeavingDevice | undefined;
  format?: TimeFormat;
}

const DAY_SECS = 86_400;
/** How long a device that somebody left alone stays above the earlier exits. */
const SHOWN_FIRST_SECS = 30 * DAY_SECS;

const STEPS: Record<string, string> = {
  declared: "Started",
  last_day: "Last day began",
  finished: "Finished",
  cancelled: "Cancelled",
  lapsed: "Ended without being used",
};

const DIFFERENCES: Record<string, string> = {
  no_notice: "The device says that somebody started to leave, but this server has no notice of it.",
  older_exit: "The device speaks of an earlier exit and not of the latest one.",
  another_step: "The device and this server do not agree about how far the leaving is.",
  receipt_missing: "The device says that it did not get the receipt of this server for its last notice.",
  not_reported: "This server has a notice that somebody is leaving, but the device no longer says so.",
  unreadable: "What the device says about leaving cannot be read.",
};

const REFUSALS: Record<string, string> = {
  unknown_exit: "this server has no notice that this exit was started",
  older_notice: "a later notice had arrived before",
  exit_ended: "the exit had ended before",
  another_exit: "another exit was running or finished",
  declared_recently: "the last start was less than 24 hours before",
  disabled_by_policy: "the rules do not allow leaving alone",
  wait_too_short: "its wait is shorter than the rules allow",
  wait_changed: "its wait is not the one from the start",
  broken_chain: "it does not follow from the notice before it",
  too_early: "it came too early",
  without_server_disabled: "the rules do not allow leaving without the server",
  too_late: "it came too late",
  refused_before: "the device had already said that this exit was finished, when it could not be",
};

/** The states in which an exit still needs attention. */
const CURRENT = new Set(["waiting", "last_day", "last_day_not_reported", "end_not_reported", "refused", "unknown"]);
const LEFT = new Set(["left_after_the_wait", "left_without_server"]);
/** The other states, in which nothing is left to do. */
const OVER = new Set(["cancelled", "lapsed", "released"]);

const known = (table: Record<string, string>, word: string): string | undefined =>
  Object.hasOwn(table, word) ? table[word] : undefined;

function badge(tone: string, word: string): string {
  return `<span class="badge ${tone}">${word}</span>`;
}

function stateText(exit: SoloExit, format: TimeFormat): [tone: string, word: string, text: string] {
  const ends = timeHtml(exit.ends_at, format);
  switch (exit.state) {
    case "waiting":
      return [
        "badge-warn",
        "Leaving",
        `Somebody has started to leave Vigil on this device. It ends on ${ends} at the earliest. The person can cancel on the device. Filtering and reports are meant to go on until then.`,
      ];
    case "last_day":
      return [
        "badge-warn",
        "Last day",
        `Protection on this device can end from ${ends}. The person has to confirm it on the device, and can still cancel.`,
      ];
    case "last_day_not_reported":
      return [
        "badge-bad",
        "Unknown",
        "The last day of the wait should have begun, but the device has not reported it. So nobody can say when protection ends, or whether it is still on.",
      ];
    case "end_not_reported":
      return [
        "badge-bad",
        "Unknown",
        "The time to confirm is over, and the device has not said whether the person left. It is unknown whether protection is still on.",
      ];
    case "cancelled":
      return ["badge-info", "Cancelled", "The person cancelled, and protection was to go on."];
    case "lapsed":
      return ["badge-info", "Not used", "The wait ended and the person did not confirm in time. Protection was to go on."];
    case "left_after_the_wait":
      return [
        "badge-warn",
        "Left alone",
        `Protection on this device has ended. The person left alone after a wait of ${Math.floor(exit.wait_secs / DAY_SECS)} days. The key holders did not release it.`,
      ];
    case "left_without_server":
      return [
        "badge-bad",
        "Left without the server",
        "Protection on this device has ended. The person left after at least 30 days in which the device did not get the answers that it needed from this server. This is no ordinary release, and you may not have been told in time.",
      ];
    case "refused":
      return [
        "badge-bad",
        "Not accepted",
        "The device reported that the person finished leaving, but what this server knows does not support that. It is recorded as an attempt to remove Vigil. The protection of the device may be off.",
      ];
    case "released":
      return ["badge-info", "Released instead", "The device was released in the usual way while the wait ran, so this exit was not used."];
    default:
      return ["badge-bad", "Unknown", "This page does not know how far this exit is."];
  }
}

function stepHtml({ step, received_at, allies_told }: ExitStep, format: TimeFormat): string {
  const name = known(STEPS, step) ?? "A step that this page does not know";
  const told =
    allies_told === 0
      ? "No ally had alerts switched on, so no message went out."
      : `Sent to ${allies_told === 1 ? "1 ally" : `${allies_told} allies`}.`;
  return `<li><strong>${name}:</strong> ${timeHtml(received_at, format)}. ${told}</li>`;
}

function seenHtml(exit: SoloExit, { allies, ownId, format = {} }: ExitContext): string {
  const name = (ally: Ally): string => (ally.moderator_id === ownId ? "you" : escapeHtml(ally.display_name));
  const seen = exit.seen_by.map((ally) => `${name(ally)} (${timeHtml(ally.seen_at, format)})`);
  const missing = allies.filter((ally) => !exit.seen_by.some((s) => s.moderator_id === ally.moderator_id)).map(name);
  const who = seen.length === 0 ? "nobody has said so" : seen.join(", ");
  const others = missing.length === 0 ? "" : ` Not said so: ${missing.join(", ")}.`;
  return `<p><strong>Seen by:</strong> ${who}.${others}</p>`;
}

/** What the steps do not say by themselves. */
function exitDetailsHtml(exit: SoloExit, context: ExitContext): string {
  const { format = {} } = context;
  const refused =
    exit.refused_at === null
      ? ""
      : `<li><strong>Said to be finished, not accepted:</strong> ${timeHtml(exit.refused_at, format)}.</li>`;
  return `<ul>${exit.steps.map((step) => stepHtml(step, format)).join("")}${refused}</ul>${seenHtml(exit, context)}`;
}

function comparisonHtml({ comparison }: DeviceExits, { device, format = {} }: ExitContext): string {
  const { result, difference, without_server_since: since } = comparison;
  const last = device?.last_heartbeat_at;
  const when = typeof last === "number" ? ` The last heartbeat came on ${timeHtml(last, format)}.` : "";
  const silent = device?.deadman_state === "missing" ? " The device is silent now, so it is unknown whether its protection still works." : "";
  const waiting =
    since === null
      ? ""
      : ` The device has lacked an answer of this server since ${timeHtml(since, format)}, as far as the server can tell. After 30 days of that, the person can leave without the server.`;
  const line = (tone: string, word: string, text: string): string =>
    `<p><strong>Device and server:</strong> ${badge(tone, word)} ${text}${when}${silent}${waiting}</p>`;
  if (result === "differs") {
    const text = known(DIFFERENCES, difference ?? "") ?? "They do not agree, in a way that this page does not know.";
    return line("badge-bad", "Do not agree", `${text} Somebody may be leaving without the usual notices.`);
  }
  if (result === "agrees") return line("badge-ok", "Agree", "The last heartbeat says the same as the notices.");
  return line("badge-warn", "Unknown", "No heartbeat has said anything about the latest notice.");
}

function refusedHtml({ refused_notices, refused_notices_not_shown: more }: DeviceExits, format: TimeFormat): string {
  if (refused_notices.length === 0) return "";
  const items = refused_notices.map(({ step, reason, refused_at }) => {
    const name = known(STEPS, step) ?? "A step that this page does not know";
    const why = known(REFUSALS, reason) ?? "for a reason that this page does not know";
    return `<li><strong>${name}:</strong> ${timeHtml(refused_at, format)}, ${why}.</li>`;
  });
  const rest = more > 0 ? `<li>${more} older ones are not shown.</li>` : "";
  return `<details><summary>Notices that this server did not accept (${refused_notices.length + more})</summary><ul>${items.join("")}${rest}</ul></details>`;
}

function headline({ device, person }: ExitContext, deviceId: string): string {
  return `${escapeHtml(device?.name ?? deviceId)}, ${escapeHtml(person)}`;
}

/** Whether the device said that an exit was finished which the server never knew. */
function claimsUnknownExit({ exits, refused_notices }: DeviceExits): boolean {
  return refused_notices.some((n) => n.step === "finished" && !exits.some((exit) => exit.exit_id === n.exit_id));
}

/** Whether the allies should look at the device now. What this page does not understand counts as that. */
export function needsAttention(entry: DeviceExits, device: LeavingDevice | undefined, now: number): boolean {
  const latest = entry.exits[0];
  if (device?.deadman_state === "unenrolled") {
    const endedAt = latest?.steps.at(-1)?.received_at ?? now;
    return latest !== undefined && LEFT.has(latest.state) && now - endedAt < SHOWN_FIRST_SECS;
  }
  return (
    entry.comparison.result === "differs" || claimsUnknownExit(entry) || (latest !== undefined && !OVER.has(latest.state))
  );
}

/** Whether saying "I have seen this" is still of use. */
function canBeSeen(exit: SoloExit): boolean {
  return CURRENT.has(exit.state) || LEFT.has(exit.state);
}

function seenButtonHtml(entry: DeviceExits, exit: SoloExit, context: ExitContext): string {
  // Whoever is not in the list of allies waits for approval, and the server does not let them say it.
  if (!context.allies.some((ally) => ally.moderator_id === context.ownId)) return "";
  if (!canBeSeen(exit) || exit.seen_by.some((s) => s.moderator_id === context.ownId)) return "";
  const label = escapeHtml(`I have seen this, about ${context.device?.name ?? entry.device_id}`);
  return `<button type="button" class="btn" data-seen-device="${escapeHtml(entry.device_id)}" data-seen-exit="${escapeHtml(exit.exit_id)}" aria-label="${label}">I Have Seen This</button>
        <p class="muted">The other allies can see that you pressed it. It changes nothing about the wait.</p>`;
}

function currentCardHtml(entry: DeviceExits, context: ExitContext): string {
  const { format = {}, device } = context;
  const exit = entry.exits[0];
  const [tone, word, text] = exit
    ? stateText(exit, format)
    : ["badge-bad", "No notice", "The device says something about leaving that this server cannot confirm. Its protection may be off."];
  const isReleased = device?.deadman_state === "unenrolled";
  const unconfirmed =
    exit && LEFT.has(exit.state) && !isReleased ? " The device has not confirmed it yet, so it still counts as enrolled." : "";
  const unknownExit =
    exit && claimsUnknownExit(entry)
      ? "<p>The device also said that an exit was finished which this server does not know. Its protection may be off.</p>"
      : "";
  return `
    <div class="triage-card" data-exit-card="${escapeHtml(entry.device_id)}" tabindex="-1">
      <div class="triage-head"><strong>${headline(context, entry.device_id)}</strong>${badge(tone, word)}</div>
      <p>${text}${unconfirmed}</p>${unknownExit}
      ${exit ? exitDetailsHtml(exit, context) : ""}
      ${isReleased ? "" : comparisonHtml(entry, context)}
      ${refusedHtml(entry, format)}
      ${exit ? seenButtonHtml(entry, exit, context) : ""}
    </div>`;
}

function earlierHtml(entry: DeviceExits, context: ExitContext, isCurrent: boolean): string[] {
  const { format = {} } = context;
  const name = headline(context, entry.device_id);
  const exits = isCurrent ? entry.exits.slice(1) : entry.exits;
  const cards = exits.map((exit, index) => {
    const [tone, word, text] = stateText(exit, format);
    const button = !isCurrent && index === 0 ? seenButtonHtml(entry, exit, context) : "";
    return `
    <div class="triage-card">
      <div class="triage-head"><strong>${name}</strong>${badge(tone, word)}</div>
      <p>${text}</p>
      ${exitDetailsHtml(exit, context)}${button}
    </div>`;
  });
  if (entry.exits_not_shown > 0) {
    cards.push(`<p class="muted">${name}: ${entry.exits_not_shown} older exits are not shown.</p>`);
  }
  const refused = isCurrent ? "" : refusedHtml(entry, format);
  if (refused !== "") cards.push(`<div class="triage-card"><strong>${name}</strong>${refused}</div>`);
  return cards;
}

const TALK = `<p><strong>What you can do is talk to the person.</strong></p>`;
const TALK_WHILE_IT_RUNS = `<p><strong>What you can do is talk to the person.</strong> No ally, no rule and no server can stop this or change the wait. Only the person can cancel, on the device.</p>`;

/** Everything about one or more people. `context` gives what belongs to a device of the person at `index`. */
export function soloExitsHtml(
  answers: SoloExits[],
  context: (index: number, deviceId: string) => ExitContext,
  now: number
): string {
  let isRunning = false;
  const current: string[] = [];
  const earlier: string[] = [];
  answers.forEach((answer, index) => {
    for (const entry of answer.devices) {
      const about = context(index, entry.device_id);
      const isCurrent = needsAttention(entry, about.device, now);
      isRunning ||= isCurrent && !LEFT.has(entry.exits[0]?.state ?? "");
      if (isCurrent) current.push(currentCardHtml(entry, about));
      earlier.push(...earlierHtml(entry, about, isCurrent));
    }
  });
  const past =
    earlier.length === 0 ? "" : `<details><summary>Earlier exits</summary>${earlier.join("")}</details>`;
  if (current.length > 0) return (isRunning ? TALK_WHILE_IT_RUNS : TALK) + current.join("") + past;
  return past === "" ? "" : `<p class="muted">No exit is running that this server knows of.</p>${past}`;
}

export function setupSoloExits(page: SoloExitsConsole) {
  const card = document.getElementById("solo-exits");
  const list = document.getElementById("solo-exits-list");
  if (!card || !list) throw new Error("Missing required element #solo-exits or #solo-exits-list");
  let ownId = "";
  let people: Person[] = [];
  let devices: LeavingDevice[] = [];
  let latestLoad = 0;

  function put(html: string): void {
    list!.innerHTML = html;
    card!.hidden = html === "";
  }

  async function load(): Promise<void> {
    const thisLoad = ++latestLoad;
    const loaded = await Promise.all(
      people.map((person) =>
        page.request<SoloExits>(`/api/v1/mod/users/${encodeURIComponent(person.id)}/solo-exits`).then(
          (answer) => ({ person, answer, failure: "" }),
          (err: unknown) => ({ person, answer: null, failure: reportFailure("load_solo_exits", err) })
        )
      )
    );
    if (thisLoad !== latestLoad) return;
    const known = loaded.flatMap(({ person, answer }) => (answer ? [{ person, answer }] : []));
    const failures = loaded.flatMap(({ person, failure }) =>
      failure === "" ? [] : [`<p><strong>${escapeHtml(person.display_name)}:</strong> ${escapeHtml(failure)}</p>`]
    );
    const html = soloExitsHtml(
      known.map(({ answer }) => answer),
      (index, deviceId) => ({
        allies: known[index].answer.allies,
        ownId,
        person: known[index].person.display_name,
        device: devices.find((d) => d.id === deviceId),
      }),
      Date.now() / 1000
    );
    put(failures.join("") + html);
    list!.querySelectorAll<HTMLButtonElement>("button[data-seen-exit]").forEach((btn) => {
      btn.addEventListener("click", () => void see(btn));
    });
  }

  async function see(btn: HTMLButtonElement): Promise<void> {
    const { seenDevice, seenExit } = btn.dataset;
    if (!seenDevice || !seenExit) return;
    btn.disabled = true;
    try {
      await page.request(`/api/v1/mod/devices/${encodeURIComponent(seenDevice)}/solo-exit/seen`, {
        method: "POST",
        body: JSON.stringify({ exit_id: seenExit }),
      });
    } catch (err) {
      btn.disabled = false;
      page.setStatus(reportFailure("see_solo_exit", err), true);
      return;
    }
    page.setStatus("Recorded that you have seen this. It changes nothing about the wait");
    await load();
    // The button is gone, so the focus goes to what it was about.
    const cards = Array.from(list!.querySelectorAll<HTMLElement>("[data-exit-card]"));
    cards.find((el) => el.dataset.exitCard === seenDevice)?.focus();
  }

  async function show(moderatorId: string, users: Person[], allDevices: LeavingDevice[]): Promise<void> {
    ownId = moderatorId;
    people = users;
    devices = allDevices;
    await load();
  }

  function clear(): void {
    latestLoad++;
    put("");
  }

  function showUnavailable(): void {
    latestLoad++;
    put(`<p class="muted">Not loaded, so it is not known whether somebody is leaving Vigil alone.</p>`);
  }

  return { show, showUnavailable, clear };
}
